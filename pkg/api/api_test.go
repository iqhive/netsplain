package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestStartStopServer(t *testing.T) {
	a := NewAPI("test_key")
	err := a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start API server: %v", err)
	}
	err = a.StopServer()
	if err != nil {
		t.Fatalf("Failed to stop API server: %v", err)
	}
}

func TestDoubleStartServer(t *testing.T) {
	a := NewAPI("test_key")
	err := a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start API server: %v", err)
	}
	defer func() {
		if err := a.StopServer(); err != nil {
			t.Errorf("Failed to stop API server: %v", err)
		}
	}()
	if err := a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", ""); err == nil {
		t.Error("Expected error on double start")
	}
}

func TestStopServerWithoutStart(t *testing.T) {
	a := NewAPI("test_key")
	if err := a.StopServer(); err == nil {
		t.Error("Expected error when stopping server that was never started")
	}
}

func TestNewAPI(t *testing.T) {
	a := NewAPI("test_key")
	if a == nil {
		t.Error("NewAPI() returned nil")
	}
}

func TestHTTPHandler(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()
	if handler == nil {
		t.Error("HTTPHandler() returned nil")
	}
}

func TestHTTPHandlerServerStart(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	reqBody := `{"address":"127.0.0.1","port":0,"verbose":false,"use_tls":false,"tls_cert_file":"","tls_key_file":""}`
	req := httptest.NewRequest(http.MethodPost, "/api/server/start", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status code %d, got %d", http.StatusOK, w.Code)
	}

	a.StopServer()
}

func TestHTTPHandlerServerStop(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", "")

	req := httptest.NewRequest(http.MethodPost, "/api/server/stop", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status code %d, got %d", http.StatusOK, w.Code)
	}
}

func TestHTTPHandlerMethodNotAllowed(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/server/start", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status code %d, got %d", http.StatusMethodNotAllowed, w.Code)
	}
}

func TestRunFullTest(t *testing.T) {
	a := NewAPI("test_key")

	summary, _ := a.RunFullTest(
		context.Background(),
		"127.0.0.1",
		59999,
		true,
		true,
		true,
		1,
		1,
		1,
		1,
		false,
		false,
		false,
	)

	if summary == nil {
		t.Error("RunFullTest() returned nil summary")
	}
}

func TestAPIKeyAuthentication(t *testing.T) {
	a := NewAPI("test_key")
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
	a := NewAPI("")
	err := a.StartHTTPServer("127.0.0.1:0")

	if err == nil {
		t.Error("StartHTTPServer should return error when API key is not set")
	}

	if err != nil && !strings.Contains(err.Error(), "API key not configured") {
		t.Errorf("Error message should mention API key configuration, got: %v", err)
	}
}

func TestRunTCPTest(t *testing.T) {
	a := NewAPI("test_key")

	_, err := a.RunTCPTest(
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
		t.Error("Expected error when running TCP test with no server")
	}
}

func TestRunUDPTest(t *testing.T) {
	a := NewAPI("test_key")

	_, err := a.RunUDPTest(
		context.Background(),
		"127.0.0.1",
		59999,
		common.SmallTest,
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
	a := NewAPI("test_key")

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
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	reqBody := `{"server_addr":"127.0.0.1","server_port":59999,"size":1,"parallel":1,"duration":1,"buffer_size":1024,"verbose":false,"use_tls":false,"use_ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/tcp", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest && w.Code != http.StatusInternalServerError {
		t.Errorf("Expected error status code (400 or 500), got %d", w.Code)
	}
}

func TestHTTPHandlerRunUDPTest(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	reqBody := `{"server_addr":"127.0.0.1","server_port":59999,"size":1,"duration":1,"bandwidth":1024,"verbose":false,"use_tls":false,"use_ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/udp", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest && w.Code != http.StatusInternalServerError {
		t.Errorf("Expected error status code (400 or 500), got %d", w.Code)
	}
}

func TestHTTPHandlerDiscoverMTU(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	reqBody := `{"server_addr":"127.0.0.1","server_port":59999,"verbose":false,"use_tls":false,"use_ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/mtu", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest && w.Code != http.StatusInternalServerError {
		t.Errorf("Expected error status code (400 or 500), got %d", w.Code)
	}
}

func TestHTTPHandlerRunFullTest(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	reqBody := `{
		"server_addr":"127.0.0.1",
		"server_port":59999,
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

	if w.Code != http.StatusOK {
		t.Errorf("Expected status code %d, got %d", http.StatusOK, w.Code)
	}
}

func TestHTTPHandlerInvalidJSON(t *testing.T) {
	a := NewAPI("test_key")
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
	a := NewAPI("test_key")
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
	a := NewAPI("")

	err := a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start server with empty API key: %v", err)
	}

	err = a.StopServer()
	if err != nil {
		t.Fatalf("Failed to stop server with empty API key: %v", err)
	}
}

func TestAuthMiddleware(t *testing.T) {
	a := NewAPI("test_key")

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

	a = NewAPI("")
	handler = a.authMiddleware(testHandler)

	req = httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("X-API-Key", "any_key")
	w = httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("Expected status code %d with empty server API key, got %d", http.StatusInternalServerError, w.Code)
	}
}

func TestHealthEndpoint(t *testing.T) {
	a := NewAPI("test_key")
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Health endpoint should be accessible without API key, got status %d", w.Code)
	}
}
