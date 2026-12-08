package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	serviceName = "excalibash-agent"
	logMaxSize  = 10 << 20 // agent.log starts over beyond this
)

// runAsService runs under the Windows service manager as a supervisor: it starts the agent (the
// same executable without --service) in a kill-on-close job and starts it again whenever the
// job empties. It follows the job rather than a pid because a self-update replaces the agent
// process by a new one (Windows has no exec), which stays in the job.
func runAsService(args []string, logPath string) error {
	exe, err := realExecutable()
	if err != nil {
		return err
	}
	return svc.Run(serviceName, &supervisor{exe: exe, args: args, logPath: logPath})
}

type supervisor struct {
	exe     string
	args    []string
	logPath string
}

func (s *supervisor) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.loop(stop)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			status <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			close(stop)
			<-done
			return false, 0
		}
	}
	return false, 0
}

// loop keeps one agent running until stop is closed.
func (s *supervisor) loop(stop <-chan struct{}) {
	backoff := 3 * time.Second
	for {
		started := time.Now()
		s.runOnce(stop)
		select {
		case <-stop:
			return
		default:
		}
		if time.Since(started) > time.Minute {
			backoff = 3 * time.Second
		}
		select {
		case <-stop:
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// runOnce starts the agent and returns once its job is empty (or stop is closed, which kills it).
func (s *supervisor) runOnce(stop <-chan struct{}) {
	out := openLog(s.logPath)
	defer out.Close()
	logf := func(format string, a ...any) {
		fmt.Fprintf(out, time.Now().Format("15:04:05")+" [service] "+format+"\n", a...)
	}
	job, err := newKillJob()
	if err != nil {
		logf("job: %v", err)
		return
	}
	defer windows.CloseHandle(job) // kills whatever is left
	cmd := exec.Command(s.exe, s.args...)
	cmd.Stdout, cmd.Stderr = out, out
	prepareGroup(cmd)
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	if err := cmd.Start(); err != nil {
		logf("démarrage de l'agent impossible : %v", err)
		return
	}
	go cmd.Wait() // releases the process; the job is what is watched
	if err := assignAndResume(job, cmd.Process.Pid); err != nil {
		logf("job: %v", err)
		_ = cmd.Process.Kill()
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			_ = windows.TerminateJobObject(job, 0)
			return
		case <-tick.C:
			if n, err := activeProcesses(job); err != nil || n == 0 {
				logf("agent arrêté, relance")
				return
			}
		}
	}
}

// assignAndResume puts a suspended process in the job, then lets its main thread run.
func assignAndResume(job windows.Handle, pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		return err
	}
	return resumeProcess(pid)
}

// resumeProcess resumes every thread of a process started with CREATE_SUSPENDED.
func resumeProcess(pid int) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != uint32(pid) {
			continue
		}
		th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if err != nil {
			return err
		}
		_, err = windows.ResumeThread(th)
		windows.CloseHandle(th)
		if err != nil {
			return err
		}
	}
	return nil
}

// jobAccounting is JOBOBJECT_BASIC_ACCOUNTING_INFORMATION.
type jobAccounting struct {
	TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime int64
	TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses     uint32
}

func activeProcesses(job windows.Handle) (uint32, error) {
	var info jobAccounting
	err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil)
	return info.ActiveProcesses, err
}

// openLog opens the service log for appending, starting it over once it is too big.
func openLog(path string) *os.File {
	if st, err := os.Stat(path); err == nil && st.Size() > logMaxSize {
		os.Rename(path, path+".1")
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		f, _ = os.Open(os.DevNull)
	}
	return f
}
