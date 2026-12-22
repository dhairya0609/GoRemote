package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Limits for one run. Builds get more room than the program itself because
// the Go compiler needs it.
const (
	buildTimeout   = 20 * time.Second
	runTimeout     = 5 * time.Second
	runCPUSeconds  = 3
	runMemoryBytes = 256 << 20
	maxOutputBytes = 64 << 10
)

// RunResult reports every stage so the UI can show what happened.
type RunResult struct {
	Check     CheckResult `json:"check"`
	Worker    string      `json:"worker,omitempty"`
	QueuedMs  int64       `json:"queuedMs"`
	BuildMs   int64       `json:"buildMs"`
	RunMs     int64       `json:"runMs"`
	Stage     string      `json:"stage"` // check | build | run | done
	Stdout    string      `json:"stdout"`
	Stderr    string      `json:"stderr"`
	ExitCode  int         `json:"exitCode"`
	TimedOut  bool        `json:"timedOut"`
	Truncated bool        `json:"truncated"`
	Error     string      `json:"error,omitempty"`
}

// pool is a fixed set of workers. The original GoRemote spread requests over
// two execution servers (Go and Rust) behind nginx; the playground keeps the
// same shape inside one process: a run waits for a free worker, and workers
// are handed out round-robin.
type pool struct {
	free chan string
	wait atomic.Int64
}

func newPool(n int) *pool {
	p := &pool{free: make(chan string, n)}
	for i := 1; i <= n; i++ {
		p.free <- fmt.Sprintf("worker-%d", i)
	}
	return p
}

func (p *pool) acquire(ctx context.Context) (string, error) {
	p.wait.Add(1)
	defer p.wait.Add(-1)
	select {
	case w := <-p.free:
		return w, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (p *pool) release(w string) { p.free <- w }

type runner struct {
	pool     *pool
	goBin    string
	cacheDir string
	mu       sync.Mutex
}

func newRunner(workers int) (*runner, error) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return nil, fmt.Errorf("go toolchain not found: %w", err)
	}
	cache := os.Getenv("PLAYGROUND_GOCACHE")
	if cache == "" {
		cache = filepath.Join(os.TempDir(), "goremote-cache")
	}
	if err := os.MkdirAll(cache, 0o777); err != nil {
		return nil, err
	}
	return &runner{pool: newPool(workers), goBin: goBin, cacheDir: cache}, nil
}

func (r *runner) run(ctx context.Context, src string) RunResult {
	res := RunResult{Stage: "check"}
	res.Check = checkSource(src)
	if !res.Check.OK {
		return res
	}

	queued := time.Now()
	worker, err := r.pool.acquire(ctx)
	if err != nil {
		res.Error = "the playground is busy; try again in a moment"
		return res
	}
	defer r.pool.release(worker)
	res.Worker = worker
	res.QueuedMs = time.Since(queued).Milliseconds()

	dir, err := os.MkdirTemp("", "run-")
	if err != nil {
		res.Error = "could not create a workspace"
		return res
	}
	defer os.RemoveAll(dir)
	if err := prepareWorkspace(dir); err != nil {
		res.Error = "could not prepare the workspace"
		return res
	}
	files := map[string]string{
		"main.go": src,
		"go.mod":  "module playground\n\ngo 1.23\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			res.Error = "could not write the program"
			return res
		}
	}

	// Build.
	res.Stage = "build"
	bin := filepath.Join(dir, "prog")
	if isWindows() {
		bin += ".exe"
	}
	buildCtx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	build := exec.CommandContext(buildCtx, r.goBin, "build", "-trimpath", "-o", bin, ".")
	build.Dir = dir
	build.Env = r.buildEnv(dir)
	sandbox(build, sandboxLimits{cpuSeconds: 30, memoryBytes: 900 << 20, wallSeconds: int(buildTimeout / time.Second), asRunner: true})
	var buildOut bytes.Buffer
	build.Stdout, build.Stderr = &buildOut, &buildOut
	start := time.Now()
	err = build.Run()
	res.BuildMs = time.Since(start).Milliseconds()
	if buildCtx.Err() != nil || killedAtDeadline(err, time.Since(start), buildTimeout) {
		res.TimedOut = true
		res.Stderr = "build took longer than " + buildTimeout.String()
		res.ExitCode = -1
		return res
	}
	if err != nil {
		res.Stderr = cleanBuildOutput(buildOut.String(), dir)
		res.ExitCode = exitCode(err)
		return res
	}

	// Run.
	res.Stage = "run"
	runCtx, cancelRun := context.WithTimeout(ctx, runTimeout)
	defer cancelRun()
	prog := exec.CommandContext(runCtx, bin)
	prog.Dir = dir
	prog.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=200MiB", "HOME=" + dir, "TMPDIR=" + dir}
	sandbox(prog, sandboxLimits{cpuSeconds: runCPUSeconds, memoryBytes: runMemoryBytes, wallSeconds: int(runTimeout / time.Second), asRunner: true})
	stdout := &capped{limit: maxOutputBytes}
	stderr := &capped{limit: maxOutputBytes}
	prog.Stdout, prog.Stderr = stdout, stderr
	prog.WaitDelay = time.Second
	start = time.Now()
	err = prog.Run()
	res.RunMs = time.Since(start).Milliseconds()
	res.Stdout, res.Stderr = stdout.String(), stderr.String()
	res.Truncated = stdout.over || stderr.over
	res.ExitCode = exitCode(err)
	if runCtx.Err() != nil || killedAtDeadline(err, time.Since(start), runTimeout) {
		res.TimedOut = true
	}
	if limitKilled(err) {
		res.ExitCode = -1 // stopped by a limit, reported the same way however it was delivered
	}
	res.Stage = "done"
	return res
}

func (r *runner) buildEnv(dir string) []string {
	path := os.Getenv("PATH")
	env := []string{
		"PATH=" + path,
		"HOME=" + dir,
		"GOCACHE=" + r.cacheDir,
		"GOPATH=" + filepath.Join(dir, "gopath"),
		"GOPROXY=off",
		"GOFLAGS=-mod=mod",
		"GOTOOLCHAIN=local",
		"CGO_ENABLED=0",
		"GOTELEMETRY=off",
	}
	if root := os.Getenv("GOROOT"); root != "" {
		env = append(env, "GOROOT="+root)
	}
	if isWindows() {
		for _, k := range []string{"SystemRoot", "TEMP", "TMP", "LOCALAPPDATA", "USERPROFILE"} {
			env = append(env, k+"="+os.Getenv(k))
		}
	}
	return env
}

// cleanBuildOutput hides the server's temp path from compiler errors.
func cleanBuildOutput(out, dir string) string {
	out = strings.ReplaceAll(out, dir+string(os.PathSeparator), "")
	out = strings.ReplaceAll(out, dir, ".")
	var keep []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "# playground") {
			continue
		}
		keep = append(keep, line)
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

// The coreutils timeout wrapper exits 124 when it stopped the program at the wall-clock
// limit, and 128+signal when the program was killed by something else (a CPU limit).
const (
	exitTimedOut = 124
	exitKilled   = 128 + 9  // SIGKILL: the hard CPU limit
	exitCPUTime  = 128 + 24 // SIGXCPU: the CPU time limit
)

func limitKilled(err error) bool {
	c := exitCode(err)
	return c == exitTimedOut || c == exitKilled || c == exitCPUTime
}

// killedAtDeadline: the wrapper stopped the program at the wall-clock limit (the server's own
// context may fire a moment later, or its kill may not be permitted in the container).
func killedAtDeadline(err error, took, limit time.Duration) bool {
	return exitCode(err) == exitTimedOut || (exitCode(err) == exitKilled && took >= limit-300*time.Millisecond)
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// capped keeps the first `limit` bytes and drops the rest.
type capped struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if room <= 0 {
		c.over = true
		return len(p), nil
	}
	if len(p) > room {
		c.buf.Write(p[:room])
		c.over = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *capped) String() string { return c.buf.String() }

func isWindows() bool { return runtime.GOOS == "windows" }

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
