package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/auth"
)

func newTestHandler(t *testing.T) http.Handler {
	t.Helper()
	am, err := auth.NewAuthManager("test_key", "admin_key", 1000, "")
	if err != nil {
		t.Fatal(err)
	}
	return NewAPI(am).HTTPHandler()
}

// Underscored keys (the documented form) and hyphenated keys must both
// select the requested server address and port.
func TestJSONKeyStylesAreAliases(t *testing.T) {
	h := newTestHandler(t)
	for _, body := range []string{
		`{"server_addr":"127.0.0.1","server_tcp_port":1,"size":"small","duration":1,"payload_size":99999999999}`,
		`{"server-addr":"127.0.0.1","server-tcp-port":1,"size":"small","duration":1,"payload-size":99999999999}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/test/tcp", bytes.NewBufferString(body))
		req.Header.Set("X-API-Key", "test_key")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "payload size") {
			t.Fatalf("body %s: got %d %q, want 400 payload-size rejection", body, w.Code, w.Body.String())
		}
	}
}

func TestDurationAboveCapIsRejected(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/api/test/udp", bytes.NewBufferString(`{"server_addr":"127.0.0.1","server_udp_port":1,"size":"small","duration":7200,"bandwidth":1}`))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("duration 7200 accepted: %d %s", w.Code, w.Body.String())
	}
}

func TestJSONResponsesAreLabelled(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
}

func TestConfigUpdateIsNotClaimed(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"duration":30}`))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("POST /api/config returned %d; it stores nothing and must not claim success", w.Code)
	}
}

// Generated keys are listed as fingerprints, never as key material.
func TestKeyListingDoesNotLeakKeys(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/api/admin/keys", nil)
	req.Header.Set("X-API-Key", "admin_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list keys: %d %s", w.Code, w.Body.String())
	}
	if body := w.Body.String(); strings.Contains(body, "admin_key") || strings.Contains(body, "test_key") {
		t.Fatalf("key listing leaks key material: %s", body)
	}
}
