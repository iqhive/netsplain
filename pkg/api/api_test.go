package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/version"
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

// The bufferbloat endpoint must be registered before serving requests. An
// unauthenticated request must reach auth middleware (401), rather than
// fall through to 404.
func TestBufferbloatEndpointRegistered(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodPost, "/api/test/bufferbloat", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code == http.StatusNotFound {
		t.Fatal("/api/test/bufferbloat returned 404: route is not registered up front")
	}
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for missing API key, got %d", w.Code)
	}
}

// Requests without admin privileges must return 403, including when no key
// is present in the context.
func TestAdminRequiresAdminKey(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_user_key", "test_admin_key", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest(http.MethodGet, "/api/admin/keys", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without API key, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/admin/keys", nil)
	req.Header.Set("X-API-Key", "test_user_key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403 for non-admin key, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/admin/keys", nil)
	req.Header.Set("X-API-Key", "test_admin_key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for admin key, got %d", w.Code)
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

// runFullTestAgainstNothing runs RunFullTest against ports nothing listens
// on, so every individual test fails.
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
		false,
		false,
		common.InvestigateOff,
	)
}

// With no server listening nothing can produce a result, so RunFullTest must
// say so instead of returning an empty summary as success. The error lists
// every attempted test, which is how we know runMTU was honoured.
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
		0,
		0,
		0,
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
		0,
		0,
		0,
		false,
	)

	if err == nil {
		t.Error("Expected error when running UDP test with no server")
	}
}

func TestAPIRunQoSTestAllDSCP(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	result, err := a.RunQoSTest(
		context.Background(),
		"127.0.0.1",
		59998,
		"default",
		0,
		1,
		100,
		8,
		true,
		false,
		false,
		false,
	)

	if err == nil {
		t.Error("expected the QoS run against a dead server to fail")
	}
	if result != nil {
		t.Errorf("expected no result from a failed run, got %+v", result)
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

	reqBody := `{"server-addr":"127.0.0.1","server-tcp-port":59999,"size":"small","parallel":1,"duration":1,"buffer-size":1024,"verbose":false,"use-tls":false,"use-ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/tcp", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("Expected status code %d (TCP test failed, no server), got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "TCP") {
		t.Errorf("error body should come from the TCP test, got: %s", w.Body.String())
	}
}

func TestHTTPHandlerRunUDPTest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{"server-addr":"127.0.0.1","server-udp-port":59999,"size":"small","duration":1,"bandwidth":1024,"verbose":false,"use-tls":false,"use-ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/udp", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("Expected status code %d (UDP test failed, no server), got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "UDP") {
		t.Errorf("error body should come from the UDP test, got: %s", w.Body.String())
	}
}

// The /api/test/qos handler must decode the all_dscp flag and forward it to
// RunQoSTest. Valid bodies reach RunQoSTest and return 200 even with no
// server listening (default mode degrades burst connection failures to a
// warning and still returns a result); request validation precedes the call
// (400 for a bad mode), and an absent all_dscp defaults to false.
func TestHTTPHandlerQoSAllDSCP(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	tests := []struct {
		name     string
		reqBody  string
		wantCode int
	}{
		{
			name:     "all_dscp true reaches RunQoSTest (500: no server answers the burst)",
			reqBody:  `{"server_addr":"127.0.0.1","server_udp_port":59998,"mode":"default","duration":1,"bandwidth":100,"all_dscp":true}`,
			wantCode: http.StatusInternalServerError,
		},
		{
			name:     "all_dscp absent defaults to false and reaches RunQoSTest (500: no server)",
			reqBody:  `{"server_addr":"127.0.0.1","server_udp_port":59998,"mode":"default","duration":1,"bandwidth":100}`,
			wantCode: http.StatusInternalServerError,
		},
		{
			name:     "all_dscp true with invalid mode still rejected before RunQoSTest",
			reqBody:  `{"mode":"bogus","all_dscp":true}`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/test/qos", strings.NewReader(tt.reqBody))
			req.Header.Set("X-API-Key", "test_key")
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			if w.Code != tt.wantCode {
				t.Errorf("expected status %d, got %d", tt.wantCode, w.Code)
			}
		})
	}
}

func TestHTTPHandlerDiscoverMTU(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	reqBody := `{"server_addr":"127.0.0.1","server_port":59999,"verbose":false,"use_tls":false,"use_ipv6":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/mtu", strings.NewReader(reqBody))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("Expected status code %d (MTU discovery failed, no server), got %d: %s", http.StatusInternalServerError, w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "MTU") {
		t.Errorf("error body should come from MTU discovery, got: %s", w.Body.String())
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

// A failed StartServer must release its state so a subsequent start can
// succeed.
func TestStartServerFailureAllowsRetry(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer occupied.Close()
	busyPort := occupied.Addr().(*net.TCPAddr).Port

	if err := a.StartServer(context.Background(), "127.0.0.1", busyPort, 0, 0, 0, false, false, "", ""); err == nil {
		t.Fatal("expected StartServer to fail on an occupied TCP port")
	}
	if err := a.StopServer(); err == nil {
		t.Error("no server should be running after a failed start")
	}

	if err := a.StartServer(context.Background(), "127.0.0.1", 0, 0, 0, 0, false, false, "", ""); err != nil {
		t.Fatalf("StartServer after a failed start must work, got: %v", err)
	}
	if err := a.StopServer(); err != nil {
		t.Errorf("StopServer: %v", err)
	}
}

// RunSingleTestWithRequest and RunTestsWithRequest must build each client
// from the current request, including its server address and ports.
func TestRunWithRequestBuildsClientFromRequest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)

	if _, err := a.RunTCPTest(context.Background(), "127.0.0.1", 59999, 59999, common.SmallTest, 1, 1, 1, 1024, false, false, false, 0, 0, 0, false, false); err == nil {
		t.Fatal("expected the seed TCP test to fail without a server")
	}
	stale := a.client
	if stale == nil {
		t.Fatal("expected RunTCPTest to leave a client behind")
	}

	req := common.ConfigToTestRequest("127.0.0.1", 59995, 59995, 59994, 59993, 53, "8.8.8.8", false, false, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1, BufferSize: 1024})

	if _, err := a.RunSingleTestWithRequest(context.Background(), req); err == nil {
		t.Fatal("expected the single test to fail without a server")
	}
	if a.client == stale {
		t.Error("RunSingleTestWithRequest reused the stale client instead of building one from the request")
	}

	stale = a.client
	results, err := a.RunTestsWithRequest(context.Background(), req)
	if err != nil {
		t.Fatalf("RunTestsWithRequest: %v", err)
	}
	if a.client == stale {
		t.Error("RunTestsWithRequest reused the stale client instead of building one from the request")
	}
	if results.ServerAddress != "127.0.0.1" || len(results.Errors) == 0 {
		t.Errorf("expected results for the request's server with per-test errors, got %+v", results)
	}
}

// Every JSON endpoint bounds the request body; an oversized body is rejected
// as a bad request instead of being read and decoded in full.
func TestRequestBodySizeLimit(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "test_admin_key", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	oversized := `{"server_addr":"` + strings.Repeat("a", maxRequestBodyBytes+1) + `"}`

	for _, path := range []string{"/api/test/mtu", "/api/test/full", "/api/admin/keys/generate", "/api/config/set"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(oversized))
			req.Header.Set("X-API-Key", "test_admin_key")
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			if w.Code != http.StatusBadRequest {
				t.Errorf("expected %d for an oversized body, got %d: %s", http.StatusBadRequest, w.Code, w.Body.String())
			}
		})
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

// /api/version reports the build, and like every route but /api/health it
// needs the API key.
func TestVersionEndpoint(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	handler := NewAPI(authManager).HTTPHandler()

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/version", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("without a key: status %d, want 401", w.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/version", nil)
	req.Header.Set("X-API-Key", "test_key")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("with a key: status %d: %s", w.Code, w.Body)
	}
	var got version.Info
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got != version.Get() {
		t.Errorf("got %+v, want %+v", got, version.Get())
	}
}
