package api

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
)

func newMSSClampHandler(t *testing.T) http.Handler {
	t.Helper()
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	return NewAPI(authManager).HTTPHandler()
}

func postMSSClamp(t *testing.T, handler http.Handler, body map[string]interface{}, apiKey string) *httptest.ResponseRecorder {
	t.Helper()
	jsonBody, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("Failed to marshal request body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/test/mss_clamp", bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

// canUseRawSockets reports whether this process may open the raw sockets
// MSS clamp detection sends its probes through (root or CAP_NET_RAW).
func canUseRawSockets() bool {
	conn, err := net.ListenPacket("ip4:icmp", "127.0.0.1")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// A valid request runs the detection against the requested server. What
// that yields depends on privileges, and each case has a definite outcome:
// with raw socket access the probes run against loopback and a result comes
// back honouring max_ttl; without it the handler must report the failure
// (500), never a 200 with an empty or all-error result.
func TestMSSClampEndpoint_ValidRequest(t *testing.T) {
	handler := newMSSClampHandler(t)
	privileged := canUseRawSockets()

	tests := []struct {
		name        string
		originalMSS int
		maxTTL      int
		wantMSS     int
		wantMaxHops int
	}{
		{"explicit values", 1460, 2, 1460, 2},
		{"zero values take the defaults (1460 / 30)", 0, 0, 1460, 30},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := postMSSClamp(t, handler, map[string]interface{}{
				"server_addr":     "127.0.0.1",
				"server_tcp_port": 5201,
				"original_mss":    tt.originalMSS,
				"max_ttl":         tt.maxTTL,
				"verbose":         false,
				"use_ipv6":        false,
			}, "test_key")

			if !privileged {
				if w.Code != http.StatusInternalServerError {
					t.Fatalf("without raw socket access expected %d, got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
				}
				if !strings.Contains(w.Body.String(), "MSS clamping detection failed") {
					t.Errorf("error body should come from the MSS clamp test, got: %s", w.Body.String())
				}
				return
			}

			if w.Code != http.StatusOK {
				t.Fatalf("expected %d, got %d: %s", http.StatusOK, w.Code, w.Body.String())
			}
			var result common.TestResult
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatalf("decode result: %v", err)
			}
			if result.Type != common.MSSClampTest {
				t.Errorf("result type %q, want %q", result.Type, common.MSSClampTest)
			}
			if n := len(result.MSSClampResults); n < 1 || n > tt.wantMaxHops {
				t.Errorf("expected between 1 and %d hop results (max_ttl), got %d", tt.wantMaxHops, n)
			}
			for _, hop := range result.MSSClampResults {
				if hop.OriginalMSS != tt.wantMSS {
					t.Errorf("hop %d: original MSS %d, want %d", hop.TTL, hop.OriginalMSS, tt.wantMSS)
				}
			}
		})
	}
}

// Values outside the TCP MSS option / IP TTL ranges are rejected up front
// with 400, before any probe is attempted.
func TestMSSClampEndpoint_InvalidParams(t *testing.T) {
	handler := newMSSClampHandler(t)

	tests := []struct {
		name        string
		originalMSS int
		maxTTL      int
		wantText    string
	}{
		{"negative original_mss", -1, 30, "original_mss"},
		{"original_mss above 65535", 65536, 30, "original_mss"},
		{"negative max_ttl", 1460, -1, "max_ttl"},
		{"max_ttl above 255", 1460, 256, "max_ttl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := postMSSClamp(t, handler, map[string]interface{}{
				"server_addr":     "127.0.0.1",
				"server_tcp_port": 5201,
				"original_mss":    tt.originalMSS,
				"max_ttl":         tt.maxTTL,
			}, "test_key")

			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected %d, got %d: %s", http.StatusBadRequest, w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), tt.wantText) {
				t.Errorf("error should name %s, got: %s", tt.wantText, w.Body.String())
			}
		})
	}
}

func TestMSSClampEndpoint_InvalidMethod(t *testing.T) {
	handler := newMSSClampHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/test/mss_clamp", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status 405 (method not allowed), got %d", w.Code)
	}
}

func TestMSSClampEndpoint_InvalidJSON(t *testing.T) {
	handler := newMSSClampHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/test/mss_clamp", bytes.NewReader([]byte("invalid json")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400 (bad request), got %d", w.Code)
	}
}

func TestMSSClampEndpoint_MissingAuth(t *testing.T) {
	handler := newMSSClampHandler(t)

	w := postMSSClamp(t, handler, map[string]interface{}{
		"server_addr":     "127.0.0.1",
		"server_tcp_port": 5201,
		"original_mss":    1460,
		"max_ttl":         30,
	}, "")

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401 (unauthorized), got %d", w.Code)
	}
}
