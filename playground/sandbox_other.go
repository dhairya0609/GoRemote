//go:build !linux

package main

import "os/exec"

// Local development on Windows or macOS: no process limits. The playground is
// only deployed on Linux, where sandbox_linux.go applies them.

type sandboxLimits struct {
	cpuSeconds  int
	memoryBytes int64
	wallSeconds int
	asRunner    bool
}

func sandbox(cmd *exec.Cmd, l sandboxLimits) {}

func prepareWorkspace(dir string) error { return nil }
