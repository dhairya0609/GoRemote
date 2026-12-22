//go:build linux

package main

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// On Linux every build and run is wrapped in prlimit (CPU time, memory,
// open files, file size) at the lowest CPU priority and, when the server runs as root,
// drops to an unprivileged "runner" user in its own process group so a
// timeout kills the program and everything it started.

type sandboxLimits struct {
	cpuSeconds  int
	memoryBytes int64
	// wallSeconds: killed by coreutils timeout, running as the same user as the program, so it
	// works even where the server's own kill is refused (containers without CAP_KILL).
	wallSeconds int
	asRunner    bool
}

func runnerIDs() (uid, gid int, ok bool) {
	if os.Geteuid() != 0 {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(envOr("PLAYGROUND_UID", "10001"))
	gid, err2 := strconv.Atoi(envOr("PLAYGROUND_GID", "10001"))
	return uid, gid, err1 == nil && err2 == nil
}

func sandbox(cmd *exec.Cmd, l sandboxLimits) {
	// Lowest CPU priority: on a small host (Render's free plan has a tenth of a CPU) a busy
	// program would otherwise starve the server, and with it the timer that stops the program.
	if n, err := exec.LookPath("nice"); err == nil {
		cmd.Args = append([]string{n, "-n", "19"}, cmd.Args...)
		cmd.Path = n
	}
	if pl, err := exec.LookPath("prlimit"); err == nil {
		args := []string{pl,
			"--cpu=" + strconv.Itoa(l.cpuSeconds),
			"--data=" + strconv.FormatInt(l.memoryBytes, 10),
			"--nofile=128",
			"--fsize=" + strconv.Itoa(64<<20),
			"--core=0",
			"--"}
		cmd.Args = append(args, cmd.Args...)
		cmd.Path = pl
	}
	if t, err := exec.LookPath("timeout"); err == nil && l.wallSeconds > 0 {
		cmd.Args = append([]string{t, "-s", "KILL", strconv.Itoa(l.wallSeconds)}, cmd.Args...)
		cmd.Path = t
	}
	attr := &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if uid, gid, ok := runnerIDs(); ok && l.asRunner {
		attr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), NoSetGroups: true}
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// prepareWorkspace hands the temp directory to the runner user.
func prepareWorkspace(dir string) error {
	if uid, gid, ok := runnerIDs(); ok {
		return os.Chown(dir, uid, gid)
	}
	return nil
}
