package server

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
)

// lockedBuffer is a log writer safe for the handler goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureServerLogs(t *testing.T, logs *lockedBuffer) {
	t.Helper()
	old := iqlog.GetWriter()
	if err := iqlog.SetWriter(logs); err != nil {
		t.Fatalf("capture server logs: %v", err)
	}
	t.Cleanup(func() {
		if err := iqlog.SetWriter(old); err != nil {
			t.Errorf("restore log writer: %v", err)
		}
	})
}

// A connection reset before its first byte (the SYN TTL walk of a
// client's TCP Fast Open investigation reaching the server, a port scan)
// is routine and must not be logged as an error; one that breaks off in
// the middle of its request still is.
func TestResetBeforeRequestIsNotAnError(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = s.Stop() }()
	logs := &lockedBuffer{}
	captureServerLogs(t, logs)

	reset := func(payload string) {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if payload != "" {
			if _, err := conn.Write([]byte(payload)); err != nil {
				t.Fatalf("write: %v", err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
	}

	reset("")
	time.Sleep(200 * time.Millisecond)
	if strings.Contains(logs.String(), "Error decoding test parameters") {
		t.Fatalf("a reset before the request was logged as an error:\n%s", logs.String())
	}

	reset(`{"type":"tcp","si`)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "Error decoding test parameters") {
		if time.Now().After(deadline) {
			t.Fatalf("a reset in the middle of the request was not logged:\n%s", logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A marked investigation connection's deliberate RST is logged at debug
// level. The same reset without a trial marker remains an error.
func TestTrialResetMidUploadIsNotAnError(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = s.Stop() }()
	logs := &lockedBuffer{}
	captureServerLogs(t, logs)

	const readErr = "Error reading from TCP connection"

	abortMidUpload := func(request string) {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if _, err := conn.Write([]byte(request + "\n")); err != nil {
			t.Fatalf("write request: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		ack := make([]byte, 64)
		if n, err := conn.Read(ack); err != nil || !strings.Contains(string(ack[:n]), "ready") {
			t.Fatalf("ready ack: %q, %v", ack[:n], err)
		}
		if _, err := conn.Write(make([]byte, 64<<10)); err != nil {
			t.Fatalf("upload: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
	}

	abortMidUpload(`{"trial":true,"type":"tcp","size":"small","parallel":1,"duration":5,"buffer-size":0,"use-fast-open":true}`)

	time.Sleep(300 * time.Millisecond)
	if strings.Contains(logs.String(), readErr) {
		t.Fatalf("a deliberate trial reset was logged as an error:\n%s", logs.String())
	}

	abortMidUpload(`{"type":"tcp","size":"small","parallel":1,"duration":5,"buffer-size":0,"use-fast-open":true}`)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), readErr) {
		if time.Now().After(deadline) {
			t.Fatalf("a reset in the middle of a normal test's upload was not logged as an error:\n%s", logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The tfo_split arm puts only the first 40 request bytes in the SYN; when
// the rest stalls the client aborts with a RST, so the server sees a reset
// partway through the request. The leading trial marker makes that routine
// too, while a partial ordinary request reset the same way stays an error
// (TestResetBeforeRequestIsNotAnError).
func TestTrialResetMidRequestIsNotAnError(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = s.Stop() }()
	logs := &lockedBuffer{}
	captureServerLogs(t, logs)

	resetAfter := func(partial string) {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if _, err := conn.Write([]byte(partial)); err != nil {
			t.Fatalf("write: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
	}

	const decodeErr = "Error decoding test parameters"
	full := common.TrialRequestPrefix + `"type":"tcp","size":"small","parallel":1,"duration":1,"buffer-size":0,"use-fast-open":true}`
	resetAfter(full[:40])
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(logs.String(), decodeErr) {
		t.Fatalf("a trial aborted mid-request was logged as an error:\n%s", logs.String())
	}

	resetAfter(`{"type":"tcp","size":"small","parallel":1,"duration":1,`)
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), decodeErr) {
		if time.Now().After(deadline) {
			t.Fatalf("a reset in the middle of an unmarked request was not logged:\n%s", logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestIsPeerAbort(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, true},
		{&net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.EPIPE)}, true},
		{io.ErrUnexpectedEOF, false},
		{os.ErrDeadlineExceeded, false},
		{errors.New("connection reset by peer"), false},
	} {
		if got := isPeerAbort(tc.err); got != tc.want {
			t.Errorf("isPeerAbort(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
