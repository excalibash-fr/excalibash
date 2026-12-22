package main

import (
	"context"
	"crypto/tls"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// RDP: the browser runs IronRDP, which speaks RDCleanPath to a gateway (here, this agent) over the
// encrypted terminal stream. The gateway opens the TCP connection to the server, forwards the
// client's X.224 request, does the TLS handshake itself (a browser has no raw TLS socket), answers
// with the server's X.224 response and certificate chain, then relays: the browser's RDP bytes in
// clear inside the end-to-end encrypted stream, TLS to the server.
//
// The server is the sealed target, never the destination named in the request: whoever can type
// in the session (any editor of the board) must not be able to point it elsewhere.

const (
	rdcleanPathVersion = 3390 // RDCleanPath version 1
	maxRDCleanPathPDU  = 64 << 10

	rdcpGeneralError     = 1
	rdcpNegotiationError = 2
	rdcpUnreachable      = 103
	rdcpDNSFailed        = 104
	rdcpTLSFailed        = 105
)

// rdcleanPathPDU mirrors RDCleanPathPdu (ironrdp-rdcleanpath): a DER SEQUENCE of explicitly
// tagged, mostly optional fields. An optional field at its zero value is left out.
type rdcleanPathPDU struct {
	Version     int64          `asn1:"explicit,tag:0"`
	Error       rdcleanPathErr `asn1:"optional,explicit,tag:1"`
	Destination string         `asn1:"optional,explicit,tag:2,utf8"`
	ProxyAuth   string         `asn1:"optional,explicit,tag:3,utf8"`
	ServerAuth  string         `asn1:"optional,explicit,tag:4,utf8"`
	PCB         string         `asn1:"optional,explicit,tag:5,utf8"`
	X224        []byte         `asn1:"optional,explicit,tag:6"`
	CertChain   [][]byte       `asn1:"optional,explicit,tag:7"`
	ServerAddr  string         `asn1:"optional,explicit,tag:9,utf8"`
}

type rdcleanPathErr struct {
	Code       int `asn1:"explicit,tag:0"`
	HTTPStatus int `asn1:"optional,explicit,tag:1"`
	WSAError   int `asn1:"optional,explicit,tag:2"`
	TLSAlert   int `asn1:"optional,explicit,tag:3"`
}

// readDER reads one DER element (tag, length, value) from r, at most limit bytes.
func readDER(r io.Reader, limit int) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if head[0] != 0x30 {
		return nil, errors.New("pas une SEQUENCE DER")
	}
	n := int(head[1])
	if n&0x80 != 0 {
		size := n & 0x7f
		if size == 0 || size > 3 {
			return nil, errors.New("longueur DER invalide")
		}
		ext := make([]byte, size)
		if _, err := io.ReadFull(r, ext); err != nil {
			return nil, err
		}
		head = append(head, ext...)
		n = 0
		for _, b := range ext {
			n = n<<8 | int(b)
		}
	}
	if len(head)+n > limit {
		return nil, errors.New("requête RDCleanPath trop grande")
	}
	buf := make([]byte, len(head)+n)
	copy(buf, head)
	if _, err := io.ReadFull(r, buf[len(head):]); err != nil {
		return nil, err
	}
	return buf, nil
}

// readTPKT reads one TPKT packet (RFC 1006): a 4-byte header whose last two bytes are the length.
func readTPKT(r io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if head[0] != 3 {
		return nil, errors.New("réponse X.224 inattendue (est-ce bien un serveur RDP ?)")
	}
	n := int(binary.BigEndian.Uint16(head[2:]))
	if n < 11 || n > 4096 {
		return nil, errors.New("réponse X.224 de taille invalide")
	}
	buf := make([]byte, n)
	copy(buf, head)
	if _, err := io.ReadFull(r, buf[4:]); err != nil {
		return nil, err
	}
	return buf, nil
}

func (r *remote) rdcpSend(p rdcleanPathPDU) {
	p.Version = rdcleanPathVersion
	b, err := asn1.Marshal(p)
	if err != nil {
		r.printf("encodage RDCleanPath : %v", err)
		return
	}
	_, _ = r.outW.Write(b)
}

func (r *remote) rdcpFail(code int, x224 []byte, format string, args ...any) int {
	r.printf(format, args...)
	r.rdcpSend(rdcleanPathPDU{Error: rdcleanPathErr{Code: code}, X224: x224})
	return 1
}

// rdpTLS is the client side towards the RDP server. Its certificate is not checked here: the chain
// goes back to the browser, which binds CredSSP to the server's key, or asks the user when the
// server doesn't use CredSSP. Old servers still offer
// TLS 1.0 and RSA key exchange only, hence the wide settings.
func rdpTLS(conn net.Conn, host string) *tls.Conn {
	suites := []uint16{}
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		if s.ID == tls.TLS_RSA_WITH_AES_128_CBC_SHA256 || s.ID == tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA {
			continue
		}
		suites = append(suites, s.ID)
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // see above
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
	}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	return tls.Client(conn, cfg)
}

func (r *remote) runRDP() int {
	req, err := readDER(r.in, maxRDCleanPathPDU)
	if err != nil {
		if r.ctx.Err() == nil {
			return r.rdcpFail(rdcpGeneralError, nil, "requête RDCleanPath illisible : %v", err)
		}
		return 1
	}
	var p rdcleanPathPDU
	if rest, err := asn1.Unmarshal(req, &p); err != nil || len(rest) > 0 {
		return r.rdcpFail(rdcpGeneralError, nil, "requête RDCleanPath invalide : %v", err)
	}
	if p.Version != rdcleanPathVersion || len(p.X224) == 0 {
		return r.rdcpFail(rdcpGeneralError, nil, "requête RDCleanPath non prise en charge (version %d)", p.Version)
	}

	addr := r.t.addr()
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(r.ctx, "tcp", addr)
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) {
			return r.rdcpFail(rdcpDNSFailed, nil, "nom inconnu : %s", r.t.Host)
		}
		var op *net.OpError
		if errors.As(err, &op) {
			err = op.Err
		}
		return r.rdcpFail(rdcpUnreachable, nil, "Impossible de joindre %s : %v", addr, err)
	}
	context.AfterFunc(r.ctx, func() { conn.Close() })
	defer conn.Close()

	if p.PCB != "" {
		if _, err := io.WriteString(conn, p.PCB); err != nil {
			return r.rdcpFail(rdcpUnreachable, nil, "envoi du PCB : %v", err)
		}
	}
	if _, err := conn.Write(p.X224); err != nil {
		return r.rdcpFail(rdcpUnreachable, nil, "envoi de la requête X.224 : %v", err)
	}
	resp, err := readTPKT(conn)
	if err != nil {
		return r.rdcpFail(rdcpGeneralError, nil, "réponse X.224 : %v", err)
	}
	// RDP_NEG_FAILURE (type 3) right after the X.224 Connection Confirm header: hand it to the
	// client, which knows how to explain it (e.g. the server requires another security protocol).
	if len(resp) >= 19 && resp[11] == 3 {
		return r.rdcpFail(rdcpNegotiationError, resp, "négociation refusée par le serveur")
	}

	tc := rdpTLS(conn, r.t.Host)
	hctx, cancel := context.WithTimeout(r.ctx, dialTimeout)
	err = tc.HandshakeContext(hctx)
	cancel()
	if err != nil {
		return r.rdcpFail(rdcpTLSFailed, nil, "TLS avec %s : %v", addr, err)
	}
	var chain [][]byte
	for _, c := range tc.ConnectionState().PeerCertificates {
		chain = append(chain, c.Raw)
	}
	if len(chain) == 0 {
		return r.rdcpFail(rdcpTLSFailed, nil, "TLS avec %s : aucun certificat", addr)
	}
	r.rdcpSend(rdcleanPathPDU{X224: resp, CertChain: chain, ServerAddr: conn.RemoteAddr().String()})
	r.printf("connecté (%s)", tls.VersionName(tc.ConnectionState().Version))

	go r.pumpInput(tc)
	_, _ = io.Copy(r.outW, tc)
	return 0
}
