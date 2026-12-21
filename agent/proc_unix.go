//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

const openNonblock = syscall.O_NONBLOCK

// procGroup is a started command and every process it spawns: a process group here.
type procGroup struct{ pid int }

// prepareGroup makes the command lead its own process group. Call before Start.
func prepareGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// newGroup returns the group of a command started after prepareGroup.
func newGroup(cmd *exec.Cmd) *procGroup { return &procGroup{pid: cmd.Process.Pid} }

// terminate asks the whole group to stop (SIGTERM: a capture flushes, a bridge shuts its kernel down).
func (g *procGroup) terminate() error { return syscall.Kill(-g.pid, syscall.SIGTERM) }

// kill stops the whole group at once.
func (g *procGroup) kill() { _ = syscall.Kill(-g.pid, syscall.SIGKILL) }
