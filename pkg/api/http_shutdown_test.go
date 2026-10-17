package api

import (
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/auth"
)

func newShutdownTestAPI(t *testing.T) *API {
	t.Helper()
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	return NewAPI(authManager)
}

// TestStopHTTPServerEndsListener checks that StopHTTPServer makes a running
// StartHTTPServer return http.ErrServerClosed (which the server command does
// not report as an error) and frees the API port.
func TestStopHTTPServerEndsListener(t *testing.T) {
	a := newShutdownTestAPI(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	l.Close()

	done := make(chan error, 1)
	go func() { done <- a.StartHTTPServer(addr) }()

	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get("http://" + addr + "/api/health")
		if err == nil {
			resp.Body.Close()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("StartHTTPServer returned before serving: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("API server did not start on %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := a.StopHTTPServer(); err != nil {
		t.Fatalf("StopHTTPServer: %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("StartHTTPServer returned %v, want http.ErrServerClosed", err)
		}
	case <-time.After(httpShutdownGrace + time.Second):
		t.Fatal("StartHTTPServer did not return after StopHTTPServer")
	}

	if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		conn.Close()
		t.Fatalf("API port %s still accepts connections after StopHTTPServer", addr)
	}

	if err := a.StopHTTPServer(); err != nil {
		t.Fatalf("second StopHTTPServer: %v", err)
	}
}

// TestStopHTTPServerBeforeStart checks that a StartHTTPServer which loses
// the race with a shutdown does not start serving afterwards.
func TestStopHTTPServerBeforeStart(t *testing.T) {
	a := newShutdownTestAPI(t)
	if err := a.StopHTTPServer(); err != nil {
		t.Fatalf("StopHTTPServer: %v", err)
	}
	if err := a.StartHTTPServer("127.0.0.1:0"); !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("StartHTTPServer after StopHTTPServer returned %v, want http.ErrServerClosed", err)
	}
}
