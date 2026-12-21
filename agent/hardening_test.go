//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// answers reports whether the agent still answers a ping: its read loop is not blocked.
func answers(c *websocket.Conn) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, _ := json.Marshal(message{T: "ping", Ts: json.RawMessage("424242")})
	if c.Write(ctx, websocket.MessageText, b) != nil {
		return false
	}
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			return false
		}
		var m message
		if json.Unmarshal(data, &m) == nil && m.T == "pong" {
			return true
		}
	}
}

func TestUnreadInputBlocksOnlyItsShell(t *testing.T) {
	url, conns := fakeServer(t)
	h := newHarness(t)
	startAgent(t, url, h)
	c := <-conns
	recv(t, c)
	send(t, c, message{T: "open", ID: "a", Key: h.sealedKey(t, "a")})
	h.waitGen(t, c, "a")
	send(t, c, h.input(t, "a", "s", 1, now(), "stty raw -echo; echo REA''DY; sleep 20\r"))
	h.waitOutput(t, c, "a", "READY")
	for i := uint64(2); i < 60; i++ {
		send(t, c, h.input(t, "a", "s", i, now(), strings.Repeat("x", 4096)))
	}
	if !answers(c) {
		t.Fatal("a program that does not read its input froze the agent")
	}
	send(t, c, message{T: "resize", ID: "a", Cols: 90, Rows: 20})
	send(t, c, message{T: "close", ID: "a"})
	if !answers(c) {
		t.Fatal("agent frozen after closing the shell")
	}
}

// The device floods us with requests to answer and never reads: our answers, then the resize, block.
func TestStuckDeviceBlocksOnlyItsSession(t *testing.T) {
	url, conns := fakeServer(t)
	h := newHarness(t)
	startAgent(t, url, h)
	c := <-conns
	recv(t, c)
	ln, port := listen(t)
	stuck := make(chan struct{})
	go func() {
		k, err := ln.Accept()
		if err != nil {
			return
		}
		defer k.Close()
		_ = k.(*net.TCPConn).SetReadBuffer(4096)
		flood := bytes.Repeat([]byte{tnIAC, tnDO, 99}, 20000)
		for {
			_ = k.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := k.Write(flood); err != nil {
				close(stuck) // the agent no longer reads: it is blocked writing
				break
			}
		}
		time.Sleep(20 * time.Second)
	}()
	send(t, c, message{T: "open", ID: "d", Key: h.remoteKey(t, "d", map[string]any{"kind": "telnet", "host": "127.0.0.1", "port": port})})
	select {
	case <-stuck:
	case <-time.After(60 * time.Second):
		t.Skip("could not fill the connection on this machine")
	}
	send(t, c, message{T: "resize", ID: "d", Cols: 100, Rows: 30})
	send(t, c, message{T: "resize", ID: "d", Cols: 101, Rows: 31})
	if !answers(c) {
		t.Fatal("a device that does not read froze the agent")
	}
}

func hubFor(t *testing.T, target string) (*webHub, *tunnel) {
	t.Helper()
	auth := bytes.Repeat([]byte{7}, 32)
	w := newWebHub(auth)
	tn := openTunnel(t, w, auth, "w1", map[string]any{"url": target})
	if tn == nil {
		t.Fatal("tunnel refused")
	}
	return w, tn
}

func resText(res httpRes) string { b, _ := b64.DecodeString(res.B); return string(b) }

func TestWebSocketRedirectNotFollowed(t *testing.T) {
	reached := make(chan struct{}, 1)
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached <- struct{}{} }))
	defer other.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/internal", http.StatusFound)
	}))
	defer site.Close()
	w, tn := hubFor(t, site.URL)
	out := newTestOutbox()
	w.wsOpen(sealedOpen(t, tn.key, "w1", "sidsidsidsidsidsid", now(), wsOpenSpec{P: "/ws"}), out)
	if m := out.next(t); m.T != "ws.ack" {
		t.Fatalf("got %s", m.T)
	}
	select {
	case <-reached:
		t.Fatal("the redirect led the agent to another server")
	default:
	}
}

func TestTunnelErrorHidesPassword(t *testing.T) {
	w, tn := hubFor(t, "http://admin:S3cret@127.0.0.1:1/")
	if text := resText(w.forward(tn, httpReq{M: "GET", P: "/"}, new(int64))); strings.Contains(text, "S3cret") {
		t.Fatalf("password shown: %s", text)
	}
}

func TestTunnelRefusesUpgradeAnswer(t *testing.T) {
	ln, port := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = c.Read(make([]byte, 4096))
				_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n")
				time.Sleep(20 * time.Second)
				c.Close()
			}()
		}
	}()
	w, tn := hubFor(t, "http://127.0.0.1:"+strconv.Itoa(port))
	done := make(chan httpRes, 1)
	go func() { done <- w.forward(tn, httpReq{M: "GET", P: "/"}, new(int64)) }()
	select {
	case res := <-done:
		if res.S != 502 {
			t.Fatalf("status %d", res.S)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a 101 answer holds the request for ever")
	}
}

func TestTunnelBuffersAreBounded(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 1<<20))
	}))
	defer site.Close()
	w, tn := hubFor(t, site.URL)
	w.buffered.Store(maxWebBuffered - 1000)
	held := int64(0)
	if res := w.forward(tn, httpReq{M: "GET", P: "/"}, &held); res.S != 503 {
		t.Fatalf("status %d beyond the budget", res.S)
	}
	w.buffered.Add(-held)
	if got := w.buffered.Load(); got != maxWebBuffered-1000 {
		t.Fatalf("budget not given back: %d", got)
	}
	w.buffered.Store(0)
	if res := w.forward(tn, httpReq{M: "GET", P: "/"}, new(int64)); res.S != 200 || len(resText(res)) != 1<<20 {
		t.Fatalf("normal answer refused (%d)", res.S)
	}
}

func TestOneTunnelLeavesRoomForOthers(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer site.Close()
	w, tn := hubFor(t, site.URL)
	tn.inflight.Store(maxTunnelInflight)
	other := openTunnel(t, w, bytes.Repeat([]byte{7}, 32), "w2", map[string]any{"url": site.URL})
	status := func(tn *tunnel, id string) int {
		out := newTestOutbox()
		w.request(frame(t, tn, id, "rid-"+id, httpReq{M: "GET", P: "/"}), out)
		m := out.next(t)
		raw, _ := b64.DecodeString(m.D)
		pt, err := unbox(tn.key, raw, "eb:http-res:"+id+":rid-"+id)
		if err != nil {
			t.Fatal(err)
		}
		var res httpRes
		_ = json.Unmarshal(pt, &res)
		return res.S
	}
	if s := status(tn, "w1"); s != 503 {
		t.Fatalf("saturated tunnel: %d", s)
	}
	if s := status(other, "w2"); s != 200 {
		t.Fatalf("other tunnel: %d", s)
	}
}

func TestUnderTargetOtherDotDots(t *testing.T) {
	for _, p := range []string{"/..;/manager", `/..\admin`, `/a\..\..\admin`, "/x/..;a=b/y"} {
		if got, ok := underTarget("/app", p); ok {
			t.Errorf("%q accepted under a prefix (%q)", p, got)
		}
		if _, ok := underTarget("/", p); !ok {
			t.Errorf("%q refused without a prefix", p)
		}
	}
}

func TestRequestsFromBeforeTheStartAreRefused(t *testing.T) {
	startedAt = time.Now()
	defer func() { startedAt = time.Time{} }()
	if tsFresh(now() - 10_000) {
		t.Fatal("a request sealed before the start is accepted: it may have been served already")
	}
	if !tsFresh(now()) {
		t.Fatal("a fresh request is refused")
	}
}

const abcSHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func TestUploadNeverTouchesASwappedFile(t *testing.T) {
	e := newFileEnv(t)
	victim := filepath.Join(t.TempDir(), "private")
	os.WriteFile(victim, []byte("secret"), 0o600)
	final := filepath.Join(e.dir, "report.txt")
	os.WriteFile(final, []byte("x"), 0o666)
	os.Chmod(final, 0o666)
	e.send(map[string]any{"op": "put", "xfer": "xferxfer1", "name": "report.txt", "size": 3, "overwrite": true})
	e.next()
	parts, _ := filepath.Glob(filepath.Join(e.dir, ".report.txt.excalibash-part-*"))
	if len(parts) != 1 {
		t.Fatalf("parts: %v", parts)
	}
	os.Rename(parts[0], parts[0]+".moved")
	os.Symlink(victim, parts[0])
	e.send(map[string]any{"op": "chunk", "xfer": "xferxfer1", "n": 0, "data": b64.EncodeToString([]byte("abc"))})
	e.next()
	e.send(map[string]any{"op": "end", "xfer": "xferxfer1", "sha256": abcSHA256})
	if _, b := e.next(); b["error"] == nil {
		t.Fatalf("a swapped file was installed: %v", b)
	}
	if st, _ := os.Stat(victim); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode of another file changed to %o", st.Mode().Perm())
	}
	if st, err := os.Lstat(final); err != nil || !st.Mode().IsRegular() {
		t.Fatal("destination replaced by the planted link")
	}
}

func TestUploadKeepsTheModeOfTheReplacedFile(t *testing.T) {
	e := newFileEnv(t)
	final := filepath.Join(e.dir, "run.sh")
	os.WriteFile(final, []byte("x"), 0o700)
	os.Chmod(final, 0o750)
	e.upload("run.sh", []byte("abc"), map[string]any{"overwrite": true})
	st, err := os.Stat(final)
	if b, _ := os.ReadFile(final); err != nil || string(b) != "abc" || st.Mode().Perm() != 0o750 {
		t.Fatalf("%q, mode %v, %v", b, st.Mode(), err)
	}
}

func TestNamedPipesDoNotHoldTransfers(t *testing.T) {
	e := newFileEnv(t)
	for i := range maxXfers + 1 {
		name := fmt.Sprintf("f%d", i)
		if err := syscall.Mkfifo(filepath.Join(e.dir, name), 0o666); err != nil {
			t.Skip(err)
		}
		e.send(map[string]any{"op": "get", "xfer": fmt.Sprintf("xferxfer%d", i), "path": name})
		if _, b := e.next(); !strings.Contains(fmt.Sprint(b["error"]), "ordinaires") {
			t.Fatalf("pipe %d: %v", i, b)
		}
	}
	e.send(map[string]any{"op": "ls", "path": "f0"})
	if _, b := e.next(); b["error"] == nil {
		t.Fatal("a pipe listed as a folder")
	}
}

// A jump host that writes a prompt looking like the next host's cannot hide who is asking.
func TestJumpHostCannotPoseAsTheTarget(t *testing.T) {
	isolate(t)
	ln, port := listen(t)
	key := newSignerT(t)
	go func() {
		k, err := ln.Accept()
		if err != nil {
			return
		}
		cfg := &ssh.ServerConfig{KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			_, _ = ask("", "hello\r\n[core.lan] fake\u202e", []string{"\r\x1b[2K[core.lan] admin password: "}, []bool{false})
			return nil, fmt.Errorf("no")
		}}
		cfg.AddHostKey(key)
		_, _, _, _ = ssh.NewServerConn(k, cfg)
	}()
	tm := startTerm(t, target{Kind: "ssh", Host: "core.lan", Port: 22, User: "admin", HostKeyCheck: "tofu", Via: []target{{Kind: "ssh", Host: "127.0.0.1", Port: port, User: "j", HostKeyCheck: "tofu"}}})
	tm.waitFor(t, "admin password: ")
	o := tm.output()
	if strings.Contains(o, "\x1b[2K") || strings.Contains(o, "\u202e") {
		t.Fatalf("control characters kept: %q", o)
	}
	for _, line := range strings.FieldsFunc(o, func(r rune) bool { return r == '\r' || r == '\n' }) {
		if strings.HasPrefix(line, "[core.lan]") {
			t.Fatalf("line without its real author: %q", line)
		}
	}
	tm.send("\x03")
}

func TestLogsKeepOneLinePerEvent(t *testing.T) {
	var b bytes.Buffer
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	h := newHarness(t)
	handle(message{T: "rekey", ID: "x\n[agent] update: 9.9.9 installed\x1b[2J", Key: "AA"}, newManager(h.priv), nil)
	if s := strings.TrimSpace(b.String()); s == "" || strings.ContainsAny(s, "\n\x1b") {
		t.Fatalf("%q", s)
	}
}

func TestProgramsDoNotReceiveTheAgentSecrets(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "ping"), []byte("#!/bin/sh\necho \"[$EXCALIBASH_TOKEN$EXCALIBASH_KEY]\" > "+d+"/env\n"), 0o755)
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	t.Setenv("EXCALIBASH_TOKEN", "tok")
	t.Setenv("EXCALIBASH_KEY", "machinekey")
	probeAll([]string{"127.0.0.1"}, ping)
	if b, err := os.ReadFile(d + "/env"); err != nil || strings.TrimSpace(string(b)) != "[]" {
		t.Fatalf("%q %v", b, err)
	}
}
