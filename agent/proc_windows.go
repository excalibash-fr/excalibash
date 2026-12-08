package main

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// procGroup is a started command and every process it spawns: a job object here, closed (and
// so killed) with the agent even if the agent crashes.
type procGroup struct {
	cmd *exec.Cmd
	job windows.Handle
}

// prepareGroup hides the console window a child would otherwise open. Call before Start.
func prepareGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// newGroup puts a started command in a new kill-on-close job. Should that fail, kill still stops
// the command itself.
func newGroup(cmd *exec.Cmd) *procGroup {
	g := &procGroup{cmd: cmd}
	job, err := newKillJob()
	if err != nil {
		return g
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		windows.CloseHandle(job)
		return g
	}
	defer windows.CloseHandle(h)
	if windows.AssignProcessToJobObject(job, h) != nil {
		windows.CloseHandle(job)
		return g
	}
	g.job = job
	return g
}

// terminate stops the group: Windows has no SIGTERM for console programs without a console.
func (g *procGroup) terminate() error {
	g.kill()
	return nil
}

func (g *procGroup) kill() {
	if g.job != 0 {
		_ = windows.TerminateJobObject(g.job, 1)
		return
	}
	_ = g.cmd.Process.Kill()
}

// newKillJob creates a job whose processes all die when its last handle is closed.
func newKillJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}
