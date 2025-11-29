package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iqhive/netsplain/pkg/auth"
)

func TestMSSClampEndpoint_ValidRequest(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	requestBody := map[string]interface{}{
		"server-addr":  "127.0.0.1",
		"server-port":  5201,
		"original-mss": 1460,
		"max-ttl":      30,
		"verbose":      false,
		"use-ipv6":     false,
	}

	jsonBody, err := json.Marshal(requestBody)
	if err != nil {
		t.Fatalf("Failed to marshal request body: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/test/mss_clamp", bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "test_key")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200 (OK), got %d", w.Code)
	}
}

func TestMSSClampEndpoint_InvalidMethod(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest("GET", "/api/test/mss_clamp", nil)
	req.Header.Set("X-API-Key", "test_key")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("Expected status 405 (method not allowed), got %d", w.Code)
	}
}

func TestMSSClampEndpoint_InvalidJSON(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	req := httptest.NewRequest("POST", "/api/test/mss_clamp", bytes.NewReader([]byte("invalid json")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "test_key")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400 (bad request), got %d", w.Code)
	}
}

func TestMSSClampEndpoint_DefaultValues(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	requestBody := map[string]interface{}{
		"server-addr":  "127.0.0.1",
		"server-port":  5201,
		"original-mss": 0,
		"max-ttl":      0,
		"verbose":      false,
		"use-ipv6":     false,
	}

	jsonBody, err := json.Marshal(requestBody)
	if err != nil {
		t.Fatalf("Failed to marshal request body: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/test/mss_clamp", bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", "test_key")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200 (OK), got %d", w.Code)
	}
}

func TestMSSClampEndpoint_MissingAuth(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	a := NewAPI(authManager)
	handler := a.HTTPHandler()

	requestBody := map[string]interface{}{
		"server-addr":  "127.0.0.1",
		"server-port":  5201,
		"original-mss": 1460,
		"max-ttl":      30,
		"verbose":      false,
		"use-ipv6":     false,
	}

	jsonBody, err := json.Marshal(requestBody)
	if err != nil {
		t.Fatalf("Failed to marshal request body: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/test/mss_clamp", bytes.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Expected status 401 (unauthorized), got %d", w.Code)
	}
}
