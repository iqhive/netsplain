package auth

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNewAuthManager(t *testing.T) {
	userKey := "test-user-key"
	adminKey := "test-admin-key"
	rateLimit := 50
	auditLogPath := ""

	am, err := NewAuthManager(userKey, adminKey, rateLimit, auditLogPath)
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	if am == nil {
		t.Fatal("Auth manager is nil")
	}

	if len(am.keys) != 2 {
		t.Errorf("Expected 2 keys, got %d", len(am.keys))
	}

	userKeyInfo, exists := am.keys[userKey]
	if !exists {
		t.Error("User key not found")
	}
	if userKeyInfo.Role != RoleUser {
		t.Errorf("Expected user role, got %s", userKeyInfo.Role)
	}

	adminKeyInfo, exists := am.keys[adminKey]
	if !exists {
		t.Error("Admin key not found")
	}
	if adminKeyInfo.Role != RoleAdmin {
		t.Errorf("Expected admin role, got %s", adminKeyInfo.Role)
	}
}

func TestValidateKey(t *testing.T) {
	userKey := "test-user-key"
	adminKey := "test-admin-key"

	am, err := NewAuthManager(userKey, adminKey, 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	keyInfo, valid := am.ValidateKey(userKey)
	if !valid {
		t.Error("User key validation failed")
	}
	if keyInfo.Role != RoleUser {
		t.Errorf("Expected user role, got %s", keyInfo.Role)
	}

	keyInfo, valid = am.ValidateKey(adminKey)
	if !valid {
		t.Error("Admin key validation failed")
	}
	if keyInfo.Role != RoleAdmin {
		t.Errorf("Expected admin role, got %s", keyInfo.Role)
	}

	_, valid = am.ValidateKey("invalid-key")
	if valid {
		t.Error("Invalid key should not validate")
	}
}

func TestGenerateAPIKey(t *testing.T) {
	am, err := NewAuthManager("", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	key, err := am.GenerateAPIKey(RoleUser, "Test user key")
	if err != nil {
		t.Fatalf("Failed to generate API key: %v", err)
	}

	if len(key) != 64 {
		t.Errorf("Expected key length 64, got %d", len(key))
	}

	keyInfo, valid := am.ValidateKey(key)
	if !valid {
		t.Error("Generated key should be valid")
	}
	if keyInfo.Role != RoleUser {
		t.Errorf("Expected user role, got %s", keyInfo.Role)
	}
	if keyInfo.Description != "Test user key" {
		t.Errorf("Expected description 'Test user key', got '%s'", keyInfo.Description)
	}
}

func TestRevokeKey(t *testing.T) {
	userKey := "test-user-key"

	am, err := NewAuthManager(userKey, "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	_, valid := am.ValidateKey(userKey)
	if !valid {
		t.Error("Key should be valid before revocation")
	}

	revoked := am.RevokeKey(userKey)
	if !revoked {
		t.Error("Key revocation should succeed")
	}

	_, valid = am.ValidateKey(userKey)
	if valid {
		t.Error("Key should be invalid after revocation")
	}

	revoked = am.RevokeKey("non-existent-key")
	if revoked {
		t.Error("Revoking non-existent key should fail")
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2)
	clientIP := "192.168.1.1"

	if !rl.Allow(clientIP) {
		t.Error("First request should be allowed")
	}

	if !rl.Allow(clientIP) {
		t.Error("Second request should be allowed")
	}

	if rl.Allow(clientIP) {
		t.Error("Third request should be denied")
	}

	differentIP := "192.168.1.2"
	if !rl.Allow(differentIP) {
		t.Error("Request from different IP should be allowed")
	}
}

func TestAuditLogger(t *testing.T) {
	tmpFile := os.TempDir() + "/test_audit.log"
	defer os.Remove(tmpFile)

	logger, err := NewAuditLogger(tmpFile)
	if err != nil {
		t.Fatalf("Failed to create audit logger: %v", err)
	}
	defer logger.Close()

	event := AuditEvent{
		Timestamp:  time.Now(),
		ClientIP:   "192.168.1.1",
		APIKey:     "test123...",
		Role:       "user",
		Method:     "GET",
		Path:       "/api/test",
		StatusCode: 200,
		UserAgent:  "test-agent",
		Duration:   "100ms",
	}

	logger.Log(event)

	content, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("Failed to read audit log: %v", err)
	}

	logContent := string(content)
	if !strings.Contains(logContent, "192.168.1.1") {
		t.Error("Log should contain client IP")
	}
	if !strings.Contains(logContent, "GET") {
		t.Error("Log should contain HTTP method")
	}
	if !strings.Contains(logContent, "/api/test") {
		t.Error("Log should contain request path")
	}
}

func TestGetClientIP(t *testing.T) {
	req := httptest.NewRequest("GET", "/test", nil)
	req.RemoteAddr = "192.168.1.1:12345"

	ip := GetClientIP(req)
	if ip != "192.168.1.1:12345" {
		t.Errorf("Expected '192.168.1.1:12345', got '%s'", ip)
	}

	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	ip = GetClientIP(req)
	if ip != "10.0.0.1" {
		t.Errorf("Expected '10.0.0.1', got '%s'", ip)
	}

	req.Header.Del("X-Forwarded-For")
	req.Header.Set("X-Real-IP", "172.16.0.1")
	ip = GetClientIP(req)
	if ip != "172.16.0.1" {
		t.Errorf("Expected '172.16.0.1', got '%s'", ip)
	}
}

func TestSecureCompare(t *testing.T) {
	if !SecureCompare("test", "test") {
		t.Error("Identical strings should compare as equal")
	}

	if SecureCompare("test", "different") {
		t.Error("Different strings should not compare as equal")
	}

	if SecureCompare("", "test") {
		t.Error("Empty and non-empty strings should not compare as equal")
	}
}

func TestListKeys(t *testing.T) {
	userKey := "test-user-key"
	adminKey := "test-admin-key"

	am, err := NewAuthManager(userKey, adminKey, 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}

	keys := am.ListKeys()
	if len(keys) != 2 {
		t.Errorf("Expected 2 keys, got %d", len(keys))
	}

	for _, key := range keys {
		if len(key.Key) != 11 {
			t.Errorf("Expected truncated key length 11 (8 chars + '...'), got %d", len(key.Key))
		}
		if !strings.HasSuffix(key.Key, "...") {
			t.Error("Truncated key should end with '...'")
		}
	}
}
