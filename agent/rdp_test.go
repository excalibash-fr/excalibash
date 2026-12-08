package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"io"
	"math/big"
	"testing"
	"time"
)

// A Connection Request as IronRDP sends it (TPKT + X.224 CR + RDP_NEG_REQ asking for SSL|HYBRID).
var x224Request = []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}

// confirm builds the server's Connection Confirm with an RDP_NEG_RSP (type 2) or RDP_NEG_FAILURE (3).
func confirm(negType byte, value byte) []byte {
	return []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, negType, 0, 8, 0, value, 0, 0, 0}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake-rdp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// fakeRDP answers the X.224 request with reply, then (unless it is a failure) runs TLS and
// answers "ping" with "pong". It reports what it received before TLS.
func fakeRDP(t *testing.T, reply []byte) (int, tls.Certificate, chan []byte) {
	ln, port := listen(t)
	cert := selfSigned(t)
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := readTPKT(conn)
		got <- req
		if err != nil {
			return
		}
		conn.Write(reply)
		if reply[11] != 2 {
			return
		}
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
		b := make([]byte, 4)
		if _, err := io.ReadFull(tc, b); err == nil && string(b) == "ping" {
			tc.Write([]byte("pong"))
		}
		io.Copy(io.Discard, tc)
	}()
	return port, cert, got
}

func rdpRequest(t *testing.T, p rdcleanPathPDU) []byte {
	t.Helper()
	p.Version = rdcleanPathVersion
	b, err := asn1.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// firstPDU decodes the RDCleanPath answer at the start of the stream.
func firstPDU(t *testing.T, tm *term) (rdcleanPathPDU, []byte) {
	t.Helper()
	var raw []byte
	waitUntil(t, func() bool {
		b, err := readDER(bytes.NewReader([]byte(tm.output())), maxRDCleanPathPDU)
		raw = b
		return err == nil
	}, "an RDCleanPath answer%s", "", tm.output)
	var p rdcleanPathPDU
	if rest, err := asn1.Unmarshal(raw, &p); err != nil || len(rest) > 0 {
		t.Fatalf("answer %x: %v", raw, err)
	}
	return p, raw
}

func TestRDPGateway(t *testing.T) {
	port, cert, got := fakeRDP(t, confirm(2, 1))
	tm := startTerm(t, target{Kind: "rdp", Host: "127.0.0.1", Port: port})
	// The destination in the request is ignored: the sealed target decides.
	tm.r.Write(rdpRequest(t, rdcleanPathPDU{Destination: "10.255.255.1:3389", ProxyAuth: "x", X224: x224Request}))
	if b := <-got; !bytes.Equal(b, x224Request) {
		t.Fatalf("server received %x", b)
	}
	p, raw := firstPDU(t, tm)
	if !bytes.HasPrefix(raw[4:], []byte{0xa0, 4, 2, 2, 0x0d, 0x3e}) { // 30 82 LL LL, then the version
		t.Fatalf("version field: %x", raw)
	}
	if p.Error.Code != 0 || !bytes.Equal(p.X224, confirm(2, 1)) || len(p.CertChain) != 1 ||
		!bytes.Equal(p.CertChain[0], cert.Certificate[0]) || p.ServerAddr == "" {
		t.Fatalf("answer %+v", p)
	}
	tm.r.Write([]byte("ping"))
	tm.waitFor(t, "pong")
	if out := tm.output(); out != string(raw)+"pong" {
		t.Fatalf("stream %q, want the answer and the server's bytes only", out)
	}
}

func TestRDPNegotiationFailure(t *testing.T) {
	port, _, _ := fakeRDP(t, confirm(3, 5)) // HYBRID_REQUIRED_BY_SERVER
	tm := startTerm(t, target{Kind: "rdp", Host: "127.0.0.1", Port: port})
	tm.r.Write(rdpRequest(t, rdcleanPathPDU{X224: x224Request}))
	p, _ := firstPDU(t, tm)
	if p.Error.Code != rdcpNegotiationError || !bytes.Equal(p.X224, confirm(3, 5)) {
		t.Fatalf("answer %+v", p)
	}
	if code := tm.exit(t); code == 0 {
		t.Fatal("exit code 0 after a failure")
	}
}

func TestRDPUnreachable(t *testing.T) {
	ln, port := listen(t)
	ln.Close()
	tm := startTerm(t, target{Kind: "rdp", Host: "127.0.0.1", Port: port})
	tm.r.Write(rdpRequest(t, rdcleanPathPDU{X224: x224Request}))
	p, _ := firstPDU(t, tm)
	if p.Error.Code != rdcpUnreachable {
		t.Fatalf("answer %+v", p)
	}
	tm.exit(t)
}

func TestRDPBadRequest(t *testing.T) {
	tm := startTerm(t, target{Kind: "rdp", Host: "127.0.0.1", Port: 1})
	tm.r.Write([]byte{0x30, 3, 1, 1, 0})
	p, _ := firstPDU(t, tm)
	if p.Error.Code != rdcpGeneralError {
		t.Fatalf("answer %+v", p)
	}
	tm.exit(t)
}

// The error answer, byte for byte as ironrdp-rdcleanpath would encode an error PDU with code 103.
func TestRDCleanPathEncoding(t *testing.T) {
	b, err := asn1.Marshal(rdcleanPathPDU{Version: rdcleanPathVersion, Error: rdcleanPathErr{Code: rdcpUnreachable}})
	if err != nil {
		t.Fatal(err)
	}
	want := "300f" + "a0040202" + "0d3e" + "a1073005" + "a003020167"
	if hex.EncodeToString(b) != want {
		t.Fatalf("got %x, want %s", b, want)
	}
}
