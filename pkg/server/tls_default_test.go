package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// tempPEMFiles lists temporary netsplain-*.pem files so tests can detect
// certificate or private-key files leaked by server startup.
func tempPEMFiles(t *testing.T) map[string]bool {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(os.TempDir(), "netsplain-*.pem"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	out := make(map[string]bool, len(matches))
	for _, m := range matches {
		out[m] = true
	}
	return out
}

// startDiagTestServer starts a loopback server on ephemeral ports, with or
// without the TLS listener, stopped when the test ends.
func startDiagTestServer(t *testing.T, tlsListener bool) *Server {
	t.Helper()
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, tlsListener, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

// freeTCPPort returns a loopback port that was free a moment ago.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

// dialTLS13 completes a TLS 1.3 handshake with the server's TLS port.
func dialTLS13(t *testing.T, port int) *tls.Conn {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // self-signed test server
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if v := conn.ConnectionState().Version; v != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version %#x, want TLS 1.3", v)
	}
	return conn
}

// uploadOverConn runs one short upload of the TCP test protocol on conn and
// returns the server's result.
func uploadOverConn(t *testing.T, conn net.Conn, request string, payload int) common.TestResult {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(request + "\n")); err != nil {
		t.Fatalf("request: %v", err)
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("ready: %v", err)
	}
	var ack map[string]string
	if err := json.Unmarshal(line, &ack); err != nil || ack["status"] != "ready" {
		t.Fatalf("ready ack %q: %v", line, err)
	}
	if _, err := conn.Write(make([]byte, payload)); err != nil {
		t.Fatalf("upload: %v", err)
	}
	switch c := conn.(type) {
	case *net.TCPConn:
		_ = c.CloseWrite()
	case *tls.Conn:
		_ = c.CloseWrite()
	}
	var result common.TestResult
	if err := json.NewDecoder(r).Decode(&result); err != nil {
		t.Fatalf("result: %v", err)
	}
	return result
}

const oneWayUploadRequest = `{"type":"tcp","size":"small","parallel":1,"duration":5,"buffer-size":0}`

// With no certificate files the TLS listener serves an in-memory
// self-signed certificate: TLS 1.3 works and no key material is written to
// the temp directory.
func TestTLSListenerSelfSignedInMemory(t *testing.T) {
	before := tempPEMFiles(t)

	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })

	if !s.TLSListening() {
		t.Fatal("TLSListening() = false, want the default TLS listener open")
	}
	conn := dialTLS13(t, s.GetTLSPort())
	leaf := conn.ConnectionState().PeerCertificates[0]
	if pub, ok := leaf.PublicKey.(*rsa.PublicKey); !ok || pub.N.BitLen() != selfSignedKeyBits {
		t.Errorf("self-signed key = %T, want RSA-%d (TLS first-flight timing depends on it)", leaf.PublicKey, selfSignedKeyBits)
	}
	if validity := leaf.NotAfter.Sub(leaf.NotBefore); validity < selfSignedValidity {
		t.Errorf("certificate valid for %v, want at least %v", validity, selfSignedValidity)
	}

	for f := range tempPEMFiles(t) {
		if !before[f] {
			t.Errorf("start wrote %s to the temp directory", f)
		}
	}
}

// A TLS port that cannot be bound must not take the server down when TLS
// is only the default listener: Start succeeds without it and the TCP test
// still works.
func TestTLSListenerPortBusyIsBestEffort(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port

	s := NewServer("127.0.0.1", 0, busyPort, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start with a busy optional TLS port failed: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })

	if s.TLSListening() {
		t.Fatal("TLSListening() = true although the TLS port was taken")
	}
	if got := s.GetTLSPort(); got != busyPort {
		t.Errorf("GetTLSPort() = %d, want the configured %d", got, busyPort)
	}
	if caps := s.caps.Load(); caps == nil || caps.tlsPort != 0 {
		t.Errorf("advertised TLS port = %+v, want 0 without a listener", caps)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatalf("dial TCP: %v", err)
	}
	defer conn.Close()
	result := uploadOverConn(t, conn, oneWayUploadRequest, 64*1024)
	if result.BytesReceived != 64*1024 {
		t.Errorf("BytesReceived = %d, want %d", result.BytesReceived, 64*1024)
	}
}

// Unreadable certificate files are the other optional-listener failure.
func TestTLSListenerBadCertificateIsBestEffort(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, true, missing, missing)
	if err := s.Start(); err != nil {
		t.Fatalf("start with unreadable optional TLS certificate failed: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	if s.TLSListening() {
		t.Fatal("TLSListening() = true without a loadable certificate")
	}
	if s.quicListener == nil {
		t.Fatal("QUIC did not start: it must fall back to the self-signed certificate")
	}
}

// --use-tls makes the same failure fatal, and Start must then release the
// TCP port it had already bound.
func TestTLSListenerPortBusyRequiredFails(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer busy.Close()
	busyPort := busy.Addr().(*net.TCPAddr).Port

	tcpPort := freeTCPPort(t)
	s := NewServer("127.0.0.1", tcpPort, busyPort, 0, 0, false, true, "", "")
	s.SetTLSRequired(true)
	if err := s.Start(); err == nil {
		_ = s.Stop()
		t.Fatal("Start succeeded although the required TLS port was taken")
	}
	if s.TLSListening() {
		t.Error("TLSListening() = true after a failed Start")
	}

	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tcpPort)))
	if err != nil {
		t.Fatalf("TCP port %d still held after the failed Start: %v", tcpPort, err)
	}
	_ = l.Close()
}

// QUIC serves the TLS listener's certificate, so a start generates one key.
func TestQUICSharesTLSCertificate(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })

	tlsLeaf := dialTLS13(t, s.GetTLSPort()).ConnectionState().PeerCertificates[0].Raw

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := quic.DialAddr(ctx, s.quicListener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"netsplain-quic"}}, nil) //nolint:gosec // test server
	if err != nil {
		t.Fatalf("dial QUIC: %v", err)
	}
	defer func() { _ = sess.CloseWithError(0, "done") }()
	quicLeaf := sess.ConnectionState().TLS.PeerCertificates[0].Raw

	if !bytes.Equal(tlsLeaf, quicLeaf) {
		t.Fatal("QUIC and the TLS listener serve different certificates")
	}

	if err := s.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if again := dialTLS13(t, s.GetTLSPort()).ConnectionState().PeerCertificates[0].Raw; !bytes.Equal(again, tlsLeaf) {
		t.Error("restart generated a new certificate")
	}
}
