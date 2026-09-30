package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/auth"
)

func newTestAPI(t *testing.T) (*API, http.Handler) {
	t.Helper()
	authManager, err := auth.NewAuthManager("test_key", "", 1000, "")
	if err != nil {
		t.Fatalf("auth manager: %v", err)
	}
	a := NewAPI(authManager)
	return a, a.HTTPHandler()
}

// postJSON sends an authenticated POST and returns the recorder.
func postJSON(t *testing.T, h http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// The TLS listener follows the CLI: on unless a request turns it off,
// required (and therefore on) with an explicit use_tls:true.
func TestServerTLSSettings(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name                     string
		useTLS, tlsListener      *bool
		wantListen, wantRequired bool
	}{
		{"both omitted", nil, nil, true, false},
		{"use_tls false", &no, nil, false, false},
		{"use_tls true", &yes, nil, true, true},
		{"tls_listener false", nil, &no, false, false},
		{"tls_listener true, use_tls false", &no, &yes, true, false},
		{"use_tls true wins over tls_listener false", &yes, &no, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			listen, required := serverTLSSettings(tc.useTLS, tc.tlsListener)
			if listen != tc.wantListen || required != tc.wantRequired {
				t.Errorf("serverTLSSettings = (listen %v, required %v), want (%v, %v)", listen, required, tc.wantListen, tc.wantRequired)
			}
		})
	}
}

func TestServerStartTLSDefault(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantTLS bool
	}{
		{"use_tls omitted opens TLS", `{"address":"127.0.0.1"}`, true},
		{"explicit use-tls false keeps it off", `{"address":"127.0.0.1","use-tls":false}`, false},
		{"tls_listener false wins", `{"address":"127.0.0.1","tls_listener":false}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, h := newTestAPI(t)
			w := postJSON(t, h, "/api/server/start", tc.body)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			defer func() { _ = a.StopServer() }()

			var resp map[string]interface{}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("response: %v", err)
			}
			_, hasTLSPort := resp["tls_port"]
			if hasTLSPort != tc.wantTLS {
				t.Errorf("response tls_port present = %v, want %v (%s)", hasTLSPort, tc.wantTLS, w.Body.String())
			}
			a.mu.Lock()
			listening := a.server.TLSListening()
			a.mu.Unlock()
			if listening != tc.wantTLS {
				t.Errorf("TLSListening() = %v, want %v", listening, tc.wantTLS)
			}
		})
	}
}

// A taken TLS port only disables the default listener, but fails a start
// that asked for TLS explicitly.
func TestServerStartTLSPortBusy(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)

	a, h := newTestAPI(t)
	w := postJSON(t, h, "/api/server/start", `{"address":"127.0.0.1","tls_port":`+port+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("default TLS listener on a busy port: status %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "tls_port") {
		t.Errorf("response reports a TLS port that is not listening: %s", w.Body.String())
	}
	if err := a.StopServer(); err != nil {
		t.Fatalf("stop: %v", err)
	}

	w = postJSON(t, h, "/api/server/start", `{"address":"127.0.0.1","use_tls":true,"tls_port":`+port+`}`)
	if w.Code != http.StatusInternalServerError {
		_ = a.StopServer()
		t.Fatalf("required TLS listener on a busy port: status %d, want 500", w.Code)
	}
	if err := a.StopServer(); err == nil {
		t.Error("a failed start left a server registered")
	}
}

func TestGetConfigReportsTFOKeys(t *testing.T) {
	_, h := newTestAPI(t)
	req := httptest.NewRequest(http.MethodGet, "/api/config/get", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{"tls-listener": true, "use-tcp-fast-open": true, "investigate": false, "use-tls": false} {
		if got, ok := cfg[key].(bool); !ok || got != want {
			t.Errorf("%s = %v, want %v", key, cfg[key], want)
		}
	}
}
