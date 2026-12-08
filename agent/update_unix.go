//go:build !windows

package main

import (
	"os"
	"syscall"
)

// reexec replaces the running agent with argv0, keeping its pid (and so its service).
var reexec = syscall.Exec

// removeOld deletes the previous executable.
func removeOld(path string) { os.Remove(path) }

// replaceFile moves src over dst, even while dst is running.
func replaceFile(src, dst string) error { return os.Rename(src, dst) }

// cleanupStale has nothing to do here: a running executable can always be deleted.
func cleanupStale(string) {}
