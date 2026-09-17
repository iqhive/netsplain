package server

import (
	"bytes"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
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

func TestResetBeforeRequestIsNotAnError(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer s.Stop()
	logs := &lockedBuffer{}
	old := iqlog.GetWriter()
	iqlog.SetWriter(logs)
	defer iqlog.SetWriter(old)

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
