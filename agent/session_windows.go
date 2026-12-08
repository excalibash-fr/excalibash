package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// localPTY is the machine's own shell in a pseudo-console (ConPTY, Windows 10 1809 and later).
// The shell and everything it starts live in a kill-on-close job.
type localPTY struct {
	path   string
	hpc    windows.Handle
	in     *os.File // keystrokes, to the pseudo-console
	out    *os.File // VT output, from the pseudo-console
	proc   windows.Handle
	job    windows.Handle
	pidv   int
	exited chan struct{}
	once   sync.Once
}

func startLocal(cols, rows uint16) (*localPTY, error) {
	// The shell and directory are the machine's own defaults: the server has no say in what runs here.
	shell := pickShell()
	args := []string{shell}
	if base := strings.ToLower(filepath.Base(shell)); base == "pwsh.exe" || base == "powershell.exe" {
		args = append(args, "-NoLogo")
	}

	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		closeHandles(inR, inW)
		return nil, err
	}
	var hpc windows.Handle
	err := windows.CreatePseudoConsole(coord(cols, rows), inR, outW, 0, &hpc)
	// The pseudo-console keeps its own copies of its ends.
	closeHandles(inR, outW)
	if err != nil {
		closeHandles(inW, outR)
		return nil, errors.New("pseudo-console indisponible (Windows 10 1809 ou plus récent requis) : " + err.Error())
	}
	l := &localPTY{
		path: shell, hpc: hpc, exited: make(chan struct{}),
		in: os.NewFile(uintptr(inW), "conpty-in"), out: os.NewFile(uintptr(outR), "conpty-out"),
	}
	if err := l.spawn(args); err != nil {
		l.release()
		return nil, err
	}
	return l, nil
}

// spawn starts the shell attached to the pseudo-console, suspended until it is in its job.
func (l *localPTY) spawn(args []string) error {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	defer attrs.Delete()
	// The attribute value is the console handle itself, not a pointer to it. The handle points
	// into the system heap, never into Go's, so the collector has nothing to do with it.
	hpc := *(*unsafe.Pointer)(unsafe.Pointer(&l.hpc))
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpc, unsafe.Sizeof(l.hpc)); err != nil {
		return err
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	// No standard handles: without this flag the shell would inherit the agent's, not the console's.
	si.Flags = windows.STARTF_USESTDHANDLES

	app, err := windows.UTF16PtrFromString(l.path)
	if err != nil {
		return err
	}
	cmdline, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(pickCwd())
	if err != nil {
		return err
	}
	env := envBlock(shellEnv())
	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	if err := windows.CreateProcess(app, cmdline, nil, nil, false, flags, &env[0], dir, &si.StartupInfo, &pi); err != nil {
		return err
	}
	defer windows.CloseHandle(pi.Thread)
	l.proc, l.pidv = pi.Process, int(pi.ProcessId)
	if job, err := newKillJob(); err == nil {
		if windows.AssignProcessToJobObject(job, pi.Process) == nil {
			l.job = job
		} else {
			windows.CloseHandle(job)
		}
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		return err
	}
	return nil
}

func (l *localPTY) Read(p []byte) (int, error)  { return l.out.Read(p) }
func (l *localPTY) Write(p []byte) (int, error) { return l.in.Write(p) }
func (l *localPTY) pid() int                    { return l.pidv }

func (l *localPTY) describe() string {
	return l.path + ", pid " + strconv.Itoa(l.pidv)
}

func (l *localPTY) resize(cols, rows uint16) {
	_ = windows.ResizePseudoConsole(l.hpc, coord(cols, rows))
}

func (l *localPTY) wait() int {
	defer close(l.exited)
	if _, err := windows.WaitForSingleObject(l.proc, windows.INFINITE); err != nil {
		return -1
	}
	var code uint32
	if err := windows.GetExitCodeProcess(l.proc, &code); err != nil {
		return -1
	}
	return int(int32(code))
}

// kill ends the shell and everything it started: Windows shells have no SIGHUP to honour.
func (l *localPTY) kill() {
	if l.job != 0 {
		_ = windows.TerminateJobObject(l.job, 1)
	} else if l.proc != 0 {
		_ = windows.TerminateProcess(l.proc, 1)
	}
}

// close ends the pseudo-console: its host exits, the output pipe reaches EOF and the reader stops.
func (l *localPTY) close() { l.release() }

func (l *localPTY) release() {
	l.once.Do(func() {
		windows.ClosePseudoConsole(l.hpc)
		l.in.Close()
		l.out.Close()
		closeHandles(l.job, l.proc)
	})
}

// pickShell prefers PowerShell 7, then Windows PowerShell, then cmd. EXCALIBASH_SHELL, set on the
// machine itself, overrides the choice.
func pickShell() string {
	candidates := []string{os.Getenv("EXCALIBASH_SHELL"), "pwsh.exe", "powershell.exe", os.Getenv("ComSpec"), "cmd.exe"}
	for _, sh := range candidates {
		if sh == "" {
			continue
		}
		if path, err := exec.LookPath(sh); err == nil {
			if abs, err := filepath.Abs(path); err == nil {
				return abs
			}
			return path
		}
	}
	return filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
}

func pickCwd() string {
	for _, dir := range []string{os.Getenv("USERPROFILE"), os.Getenv("SystemDrive") + `\`} {
		if dir == "" || dir == `\` {
			continue
		}
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return `C:\`
}

func coord(cols, rows uint16) windows.Coord {
	return windows.Coord{X: int16(min(cols, 0x7fff)), Y: int16(min(rows, 0x7fff))}
}

// envBlock is a Unicode environment block: NUL-separated entries ending with an empty one.
func envBlock(env []string) []uint16 {
	var b []uint16
	for _, kv := range env {
		if kv == "" || strings.ContainsRune(kv, 0) {
			continue
		}
		b = append(b, utf16.Encode([]rune(kv))...)
		b = append(b, 0)
	}
	if len(b) == 0 {
		b = append(b, 0)
	}
	return append(b, 0)
}

func closeHandles(hs ...windows.Handle) {
	for _, h := range hs {
		if h != 0 {
			windows.CloseHandle(h)
		}
	}
}
