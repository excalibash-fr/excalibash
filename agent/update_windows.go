package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
)

// staleGlob names executables moved aside because they were still running (Windows refuses to
// delete or overwrite a running executable, but lets it be renamed).
const staleGlob = ".excalibash-agent.stale-*"

// reexec starts argv0 in place of the running agent. Windows has no exec: the new process starts
// with the same arguments, environment and standard handles, then this one exits. The service
// supervisor (service_windows.go) follows the agent through its job, not through its pid.
func reexec(argv0 string, argv, env []string) error {
	cmd := exec.Command(argv0, argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

// removeOld deletes the previous executable or, while some process still runs it (the service
// supervisor does), moves it aside so that the name is free for the next update.
func removeOld(path string) {
	if err := os.Remove(path); err == nil || errors.Is(err, fs.ErrNotExist) {
		return
	}
	_ = os.Rename(path, stalePath(filepath.Dir(path)))
}

// replaceFile moves src over dst; a dst that is running is moved aside first.
func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := os.Rename(dst, stalePath(filepath.Dir(dst))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.Rename(src, dst)
}

// cleanupStale deletes the executables moved aside by earlier updates that nothing runs anymore.
func cleanupStale(dir string) {
	old, _ := filepath.Glob(filepath.Join(dir, staleGlob))
	for _, p := range old {
		os.Remove(p)
	}
}

func stalePath(dir string) string {
	return filepath.Join(dir, ".excalibash-agent.stale-"+randomID(6))
}
