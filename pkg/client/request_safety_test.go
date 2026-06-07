package client

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// TCP dial addresses must bracket IPv6 and accept pre-bracketed input.
func TestJoinHostPort(t *testing.T) {
	cases := []struct {
		host string
		port int
		want string
	}{
		{"2001:db8::1", 5201, "[2001:db8::1]:5201"},
		{"[2001:db8::1]", 5201, "[2001:db8::1]:5201"},
		{"192.168.1.10", 5201, "192.168.1.10:5201"},
		{"localhost", 5201, "localhost:5201"},
		{"example.com", 443, "example.com:443"},
		{"::1", 80, "[::1]:80"},
	}
	for _, tc := range cases {
		if got := joinHostPort(tc.host, tc.port); got != tc.want {
			t.Errorf("joinHostPort(%q, %d) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}
}

// An unspecified HTTP parallelism value must still allow the request to finish.
func TestRunHTTPTestWithParallelZeroCompletes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := NewClient("", 0, 0, 0, 0, 53, "8.8.8.8", false, false, false, false, true, nil)

	testReq := &common.TestRequest{
		TestType: common.HTTPTest,
		URL:      srv.URL,
		Method:   http.MethodGet,
		Queries:  3,
		Serial:   1,
		Parallel: 0,
	}

	done := make(chan struct{})
	var (
		result *common.TestResult
		err    error
	)
	go func() {
		defer close(done)
		result, err = c.runHTTPTestWithRequest(testReq, nil)
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("HTTP test with parallel=0 did not complete")
	}

	if err != nil {
		t.Fatalf("runHTTPTestWithRequest failed: %v", err)
	}
	if result.PacketsSent != 3 {
		t.Errorf("expected 3 requests, got %d", result.PacketsSent)
	}
	if result.PacketsReceived != 3 {
		t.Errorf("expected 3 successful requests, got %d", result.PacketsReceived)
	}
}

// HTTP response bodies must be bounded by maxHTTPResponseBodyBytes.
func TestHTTPResponseSizeCapped(t *testing.T) {
	originalCap := maxHTTPResponseBodyBytes
	maxHTTPResponseBodyBytes = 1024
	defer func() { maxHTTPResponseBodyBytes = originalCap }()

	body := strings.Repeat("x", 10*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	c := NewClient("", 0, 0, 0, 0, 53, "8.8.8.8", false, false, false, false, true, nil)

	got := c.performHTTPRequest(newHTTPTestClient(), http.MethodGet, srv.URL, nil)
	if got.Error != nil {
		t.Fatalf("performHTTPRequest failed: %v", got.Error)
	}
	if got.ResponseSize != maxHTTPResponseBodyBytes {
		t.Errorf("expected response size capped at %d, got %d", maxHTTPResponseBodyBytes, got.ResponseSize)
	}
}

// Only six-bit DSCP values may reach the socket options.
func TestRunSingleQoSTestRejectsInvalidDSCP(t *testing.T) {
	c := NewClient("127.0.0.1", 0, 0, 5201, 0, 53, "8.8.8.8", false, false, false, false, true, nil)

	testReq := common.ConfigToTestRequest("127.0.0.1", 0, 0, 5201, 0, 53, "8.8.8.8", false, false, false, false, true, nil)
	testReq.Duration = 1
	testReq.Bandwidth = 10
	for _, dscp := range []int{-1, 64, 100, 1000} {
		result, err := c.runSingleQoSTest(testReq, dscp)
		if err == nil {
			t.Errorf("DSCP %d: expected error, got result %+v", dscp, result)
		}
		if result != nil {
			t.Errorf("DSCP %d: expected nil result on validation failure", dscp)
		}
	}
}

// QUIC certificate verification must honor the configured verification policy.
func TestQUICTLSConfigHonorsVerifyCert(t *testing.T) {
	strict := NewClient("127.0.0.1", 0, 0, 0, 5202, 53, "8.8.8.8", false, false, false, true, true, nil)
	if cfg := strict.quicTLSConfig(); !cfg.InsecureSkipVerify == false {
		t.Errorf("tlsVerifyCert=true: expected InsecureSkipVerify=false, got %v", cfg.InsecureSkipVerify)
	}

	lax := NewClient("127.0.0.1", 0, 0, 0, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	if cfg := lax.quicTLSConfig(); cfg.InsecureSkipVerify != true {
		t.Errorf("tlsVerifyCert=false: expected InsecureSkipVerify=true (self-signed test servers), got %v", cfg.InsecureSkipVerify)
	}
	if cfg := lax.quicTLSConfig(); len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "netsplain-quic" {
		t.Errorf("expected netsplain-quic ALPN, got %v", cfg.NextProtos)
	}
}
