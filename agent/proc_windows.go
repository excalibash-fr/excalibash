package main

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const openNonblock = 0

// procGroup is a started command and every process it spawns: a job object here, closed (and
// so killed) with the agent even if the agent crashes.
type procGroup struct {
	cmd *exec.Cmd
	job windows.Handle
}

// prepareGroup hides the console window a child would otherwise open, and starts it suspended:
// newGroup lets it run once it is in its job, so nothing it spawns can escape the job. Call before
// Start, and always call newGroup after a successful Start.
func prepareGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_SUSPENDED}
}

// newGroup puts a started (suspended) command in a new kill-on-close job, then resumes it. Should
// the job fail, the command still runs and kill still stops the command itself.
func newGroup(cmd *exec.Cmd) *procGroup {
	g := &procGroup{cmd: cmd}
	if job, err := newKillJob(); err == nil {
		if h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); err == nil {
			if windows.AssignProcessToJobObject(job, h) == nil {
				g.job = job
			}
			windows.CloseHandle(h)
		}
		if g.job == 0 {
			windows.CloseHandle(job)
		}
	}
	if err := resumeProcess(cmd.Process.Pid); err != nil {
		g.kill() // a process that never runs would hang its session
	}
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
