//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// localPTY is the machine's own login shell.
type localPTY struct {
	cmd    *exec.Cmd
	ptmx   *os.File
	exited chan struct{}
}

func startLocal(cols, rows uint16) (*localPTY, error) {
	// The shell and directory are the machine's own defaults: the server has no say in what runs here.
	cmd := exec.Command(pickShell(), "-l")
	cmd.Dir = pickCwd()
	cmd.Env = shellEnv()
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
	if err != nil {
		return nil, err
	}
	return &localPTY{cmd: cmd, ptmx: ptmx, exited: make(chan struct{})}, nil
}

func (l *localPTY) Read(p []byte) (int, error)  { return l.ptmx.Read(p) }
func (l *localPTY) Write(p []byte) (int, error) { return l.ptmx.Write(p) }
func (l *localPTY) close()                      { l.ptmx.Close() }
func (l *localPTY) pid() int                    { return l.cmd.Process.Pid }

func (l *localPTY) describe() string {
	return l.cmd.Path + ", pid " + strconv.Itoa(l.pid())
}

func (l *localPTY) resize(cols, rows uint16) {
	_ = pty.Setsize(l.ptmx, &pty.Winsize{Cols: cols, Rows: rows})
}

func (l *localPTY) wait() int {
	err := l.cmd.Wait()
	close(l.exited)
	return exitCode(l.cmd, err)
}

// kill sends SIGHUP to the shell's process group, then SIGKILL after 2s.
func (l *localPTY) kill() {
	pgid := l.cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGHUP)
	go func() {
		select {
		case <-l.exited:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
	}()
}

func pickShell() string {
	for _, sh := range []string{os.Getenv("SHELL"), "/bin/bash", "/bin/sh"} {
		if sh == "" {
			continue
		}
		if path, err := exec.LookPath(sh); err == nil {
			return path
		}
	}
	return "/bin/sh"
}

func pickCwd() string {
	for _, dir := range []string{os.Getenv("HOME"), "/"} {
		if dir == "" {
			continue
		}
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return "/"
}
