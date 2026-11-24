package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// POST /api/test/mp_quic exists and rejects options the client could not
// honour with a 400 before any traffic (and before taking the test slot).
func TestMPQUICTestEndpointValidates(t *testing.T) {
	h := newTestAPI(t, 1000).HTTPHandler()
	for _, tc := range []struct {
		body, want string
	}{
		{`{"server_addr":"127.0.0.1","scheduler":"fastest"}`, "mp-quic-scheduler"},
		{`{"server_addr":"127.0.0.1","max_paths":17}`, "mp-quic-max-paths"},
		{`{"server_addr":"127.0.0.1","max_paths":-1}`, "max_paths"},
		{`{"server_addr":"127.0.0.1","local_addrs":["127.0.0.1","127.0.0.1"]}`, "listed twice"},
		{`{"server_addr":"127.0.0.1","local_addrs":["0.0.0.0"]}`, "wildcard"},
		{`{"server_addr":"127.0.0.1","local_addrs":["not-an-ip"]}`, "not an IP address"},
		{`{"server_addr":"127.0.0.1","server_mp_quic_port":70000}`, "mp-quic-port"},
		{`{"server_addr":"127.0.0.1","duration":100000}`, "duration"},
		{`{"scheduler":"round-robin"}`, "server_addr"},
	} {
		w := postJSON(t, h, "/api/test/mp_quic", tc.body)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: status %d body %q, want 400 naming %q", tc.body, w.Code, w.Body.String(), tc.want)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/test/mp_quic", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: status %d, want 405", w.Code)
	}
}

// Valid options reach the client: against a port with nothing listening
// the test fails (500, the client's reason), it is not a validation error.
// The request's context bounds the attempt.
func TestMPQUICTestEndpointRunsClient(t *testing.T) {
	h := newTestAPI(t, 1000).HTTPHandler()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	body := `{"server_addr":"127.0.0.1","server_mp_quic_port":35298,"local_addrs":["127.0.0.1"],"scheduler":"min-rtt","max_paths":2,"duration":1,"one_way":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/mp_quic", strings.NewReader(body)).WithContext(ctx)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status %d body %q, want 500 from the client (nothing listens on 35298)", w.Code, w.Body.String())
	}
}

// /api/server/start accepts an optional "mp_quic" object: invalid settings
// are a 400; valid ones start the server with the listener best effort,
// whose port is reported only while it runs.
func TestServerStartMPQUICOption(t *testing.T) {
	a := newTestAPI(t, 1000)
	h := a.HTTPHandler()
	for _, body := range []string{
		`{"address":"127.0.0.1","tls_listener":false,"mp_quic":{"scheduler":"fastest"}}`,
		`{"address":"127.0.0.1","tls_listener":false,"mp_quic":{"max_paths":99}}`,
		`{"address":"127.0.0.1","tls_listener":false,"quic_port":35297,"mp_quic":{"port":35297}}`,
	} {
		if w := postJSON(t, h, "/api/server/start", body); w.Code != http.StatusBadRequest {
			_ = a.StopServer()
			t.Errorf("%s: status %d, want 400", body, w.Code)
		}
	}

	w := postJSON(t, h, "/api/server/start", `{"address":"127.0.0.1","tls_listener":false,"mp_quic":{"port":0,"scheduler":"round-robin","max_paths":2}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("start with mp_quic: status %d body %q", w.Code, w.Body.String())
	}
	defer func() {
		if err := a.StopServer(); err != nil {
			t.Errorf("stop: %v", err)
		}
	}()
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	listening, port := a.server.MPQUICListening(), a.server.GetMPQUICPort()
	a.mu.Unlock()
	got, reported := resp["mp_quic_port"].(float64)
	switch {
	case listening && (!reported || int(got) != port || port == 0):
		t.Errorf("listener on %d but response reported %v", port, resp["mp_quic_port"])
	case !listening && reported:
		t.Errorf("listener not running but response reported mp_quic_port %v", got)
	}

	_ = a.StopServer()
	w = postJSON(t, h, "/api/server/start", `{"address":"127.0.0.1","tls_listener":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("plain start: status %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "mp_quic_port") {
		t.Errorf("MP-QUIC must be off unless asked for: %s", w.Body.String())
	}
}

// /api/config/get mirrors the --mp-quic* flags' defaults.
func TestGetConfigReportsMPQUICKeys(t *testing.T) {
	h := newTestAPI(t, 1000).HTTPHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/config/get", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var cfg map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["mp-quic"] != false || cfg["mp-quic-port"] != float64(common.DefaultMPQUICPort) ||
		cfg["mp-quic-scheduler"] != common.DefaultMPQUICScheduler || cfg["mp-quic-max-paths"] != float64(common.DefaultMPQUICMaxPaths) ||
		cfg["mp-quic-local-addrs"] != "" {
		t.Errorf("mp-quic defaults: %v %v %v %v %v", cfg["mp-quic"], cfg["mp-quic-port"], cfg["mp-quic-scheduler"], cfg["mp-quic-max-paths"], cfg["mp-quic-local-addrs"])
	}
}
