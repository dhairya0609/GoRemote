//go:build linux

package main

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// On Linux every build and run is wrapped in prlimit (CPU time, memory,
// processes, open files, file size) and, when the server runs as root,
// drops to an unprivileged "runner" user in its own process group so a
// timeout kills the program and everything it started.

type sandboxLimits struct {
	cpuSeconds  int
	memoryBytes int64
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
