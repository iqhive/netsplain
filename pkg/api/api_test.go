package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
)

func TestStartStopServer(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	err = a.StartServer(context.Background(), "127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start API server: %v", err)
	}
	err = a.StopServer()
	if err != nil {
		t.Fatalf("Failed to stop API server: %v", err)
	}
}

func TestDoubleStartServer(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	err = a.StartServer(context.Background(), "127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start API server: %v", err)
	}
	defer func() {
		if err := a.StopServer(); err != nil {
			t.Errorf("Failed to stop API server: %v", err)
		}
	}()
	if err := a.StartServer(context.Background(), "127.0.0.1", 0, 0, 0, 0, false, false, "", ""); err == nil {
		t.Error("Expected error on double start")
	}
}

func TestStopServerWithoutStart(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	if err := a.StopServer(); err == nil {
		t.Error("Expected error when stopping server that was never started")
	}
}

func TestNewAPI(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	if a == nil {
		t.Error("NewAPI() returned nil")
	}
}

func TestHTTPHandler(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()
	if handler == nil {
		t.Error("HTTPHandler() returned nil")
	}
}

func TestHTTPHandlerServerStart(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{"address":"127.0.0.1","tcp-port":0,"udp-port":0,"quic-port":0,"verbose":false,"use-tls":false,"tls-cert-file":"","tls-key-file":""}`
	req := httptest.NewRequest(http.MethodPost, "/api/server/start", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status code %d, got %d", http.StatusOK, w.Code)
	}

	if err := a.StopServer(); err != nil {
		t.Errorf("Failed to stop server: %v", err)
	}
}

func TestHTTPHandlerServerStop(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	if err := a.StartServer(context.Background(), "127.0.0.1", 0, 0, 0, 0, false, false, "", ""); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/server/stop", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status code %d, got %d", http.StatusOK, w.Code)
	}
}

func TestHTTPHandlerMethodNotAllowed(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/server/start", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status code %d, got %d", http.StatusMethodNotAllowed, w.Code)
	}
}

func runFullTestAgainstNothing(t *testing.T, runTCP, runUDP, runMTU bool) (*common.TestSummary, error) {
	t.Helper()
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	return a.RunFullTest(
		context.Background(),
		"127.0.0.1",
		59999,
		59999,
		59998,
		59997,
		59996,
		runTCP,
		runUDP,
		runMTU,
		1,
		1,
		1,
		1,
		false,
		false,
		false,
	)
}

func TestRunFullTest(t *testing.T) {
	summary, err := runFullTestAgainstNothing(t, true, true, true)
	if err == nil {
		t.Fatalf("expected an error when no test produced a result, got summary %+v", summary)
	}
	if summary != nil {
		t.Errorf("expected nil summary on error, got %+v", summary)
	}
	for _, want := range []string{"no test produced a result", "mtu discovery", "tcp small", "tls fast open large", "udp large"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q, got: %v", want, err)
		}
	}

	_, err = runFullTestAgainstNothing(t, true, false, false)
	if err == nil {
		t.Fatal("expected an error with TCP only and no server")
	}
	if strings.Contains(err.Error(), "mtu discovery") {
		t.Errorf("runMTU=false must not attempt MTU discovery, got: %v", err)
	}
	if strings.Contains(err.Error(), "udp") {
		t.Errorf("runUDP=false must not run UDP tests, got: %v", err)
	}

	if _, err := runFullTestAgainstNothing(t, false, false, false); err == nil || !strings.Contains(err.Error(), "no tests selected") {
		t.Errorf("expected 'no tests selected' error, got: %v", err)
	}
}

func TestAPIKeyAuthentication(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Health check endpoint should be accessible without API key, got status %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/server/stop", nil)
	req.Header.Set("X-API-Key", "test_key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code == http.StatusUnauthorized {
		t.Error("Request with valid API key should not return 401 Unauthorized")
	}

	req = httptest.NewRequest(http.MethodPost, "/api/server/stop", nil)
	req.Header.Set("X-API-Key", "wrong_key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Error("Request with invalid API key should return 401 Unauthorized")
	}

	req = httptest.NewRequest(http.MethodPost, "/api/server/stop", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Error("Request without API key should return 401 Unauthorized")
	}
}

func TestStartHTTPServerWithoutAPIKey(t *testing.T) {
	a := NewAPI(nil)
	err := a.StartHTTPServer("127.0.0.1:0")

	if err == nil {
		t.Error("StartHTTPServer should return error when auth manager is not set")
	}

	if err != nil && !strings.Contains(err.Error(), "authentication manager not configured") {
		t.Errorf("Error message should mention authentication manager configuration, got: %v", err)
	}
}

func TestRunTCPTest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	_, err = a.RunTCPTest(
		context.Background(),
		"127.0.0.1",
		59999,
		59998,
		common.SmallTest,
		1,
		1,
		1,
		1024,
		false,
		false,
		false,
	)

	if err == nil {
		t.Error("Expected error when running TCP test with no server")
	}
}

func TestRunUDPTest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	_, err = a.RunUDPTest(
		context.Background(),
		"127.0.0.1",
		59999,
		common.SmallTest,
		1,
		1,
		1024,
		false,
		false,
		false,
	)

	if err == nil {
		t.Error("Expected error when running UDP test with no server")
	}
}

func TestDiscoverMTU(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	mtu, err := a.DiscoverMTU(
		context.Background(),
		"127.0.0.1",
		59999,
		false,
		false,
		false,
	)

	if err == nil {
		t.Error("Expected error when discovering MTU with no server")
	}

	if mtu < 0 {
		t.Errorf("DiscoverMTU() returned negative MTU: %d", mtu)
	}
}

func TestHTTPHandlerRunTCPTest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{"server-addr":"127.0.0.1","server-tcp-port":59999,"size":1,"parallel":1,"duration":1,"buffer-size":1024,"verbose":false,"use-tls":false,"use-ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/tcp", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest && w.Code != http.StatusInternalServerError {
		t.Errorf("Expected error status code (400 or 500), got %d", w.Code)
	}
}

func TestHTTPHandlerRunUDPTest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{"server-addr":"127.0.0.1","server-udp-port":59999,"size":1,"duration":1,"bandwidth":1024,"verbose":false,"use-tls":false,"use-ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/udp", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest && w.Code != http.StatusInternalServerError {
		t.Errorf("Expected error status code (400 or 500), got %d", w.Code)
	}
}

func TestHTTPHandlerDiscoverMTU(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{"server-addr":"127.0.0.1","server-port":59999,"verbose":false,"use-tls":false,"use-ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/mtu", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest && w.Code != http.StatusInternalServerError {
		t.Errorf("Expected error status code (400 or 500), got %d", w.Code)
	}
}

func TestHTTPHandlerRunFullTest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{
		"server_addr":"127.0.0.1",
		"server_tcp_port":59999,
		"server_udp_port":59998,
		"server_quic_port":59997,
		"run_tcp":true,
		"run_udp":true,
		"run_mtu":true,
		"parallel":1,
		"duration":1,
		"tcp_buffer_size":1024,
		"udp_bandwidth":1024,
		"verbose":false,
		"use_tls":false,
		"use_ipv6":false
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/full", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("Expected status code %d (no test produced a result), got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "no test produced a result") {
		t.Errorf("error body should explain that no test produced a result, got: %s", body)
	}

	for _, want := range []string{"mtu discovery", "tcp small", "udp small"} {
		if !strings.Contains(body, want) {
			t.Errorf("error body should mention the attempted %q test, got: %s", want, body)
		}
	}
}

func TestHTTPHandlerInvalidJSON(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{invalid json}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/tcp", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected status code %d, got %d", http.StatusBadRequest, w.Code)
	}
}

func TestHTTPHandlerUnknownEndpoint(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/unknown", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected status code %d, got %d", http.StatusNotFound, w.Code)
	}
}

func TestServerWithEmptyAPIKey(t *testing.T) {
	authManager, err := auth.NewAuthManager("", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	err = a.StartServer(context.Background(), "127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start server with empty API key: %v", err)
	}

	err = a.StopServer()
	if err != nil {
		t.Fatalf("Failed to stop server with empty API key: %v", err)
	}
}

func TestAuthMiddleware(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	testHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := a.authMiddleware(testHandler)

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status code %d with valid key, got %d", http.StatusOK, w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-API-Key", "wrong_key")
	w = httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status code %d with invalid key, got %d", http.StatusUnauthorized, w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/test", nil)
	w = httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status code %d with missing key, got %d", http.StatusUnauthorized, w.Code)
	}

	emptyAuthManager, err := auth.NewAuthManager("", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create empty auth manager: %v", err)
	}
	a = NewAPI(emptyAuthManager)
	handler = a.authMiddleware(testHandler)

	req = httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-API-Key", "any_key")
	w = httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status code %d with empty server API key, got %d", http.StatusUnauthorized, w.Code)
	}
}

func TestHealthEndpoint(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Health endpoint should be accessible without API key, got status %d", w.Code)
	}
}
