package auth

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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
	if ip != "192.168.1.1" {
		t.Errorf("Expected '192.168.1.1', got '%s'", ip)
	}

	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	ip = GetClientIP(req)
	if ip != "192.168.1.1" {
		t.Errorf("X-Forwarded-For must be ignored, got '%s'", ip)
	}

	req.Header.Set("X-Real-IP", "172.16.0.1")
	ip = GetClientIP(req)
	if ip != "192.168.1.1" {
		t.Errorf("X-Real-IP must be ignored, got '%s'", ip)
	}

	req.RemoteAddr = "no-port"
	ip = GetClientIP(req)
	if ip != "no-port" {
		t.Errorf("Expected fallback 'no-port', got '%s'", ip)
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
		if !strings.HasPrefix(key.Key, "sha256:") {
			t.Errorf("Expected a fingerprint, got %q", key.Key)
		}
		if strings.Contains(key.Key, userKey) || strings.Contains(key.Key, adminKey) {
			t.Errorf("listing leaks key material: %q", key.Key)
		}
	}

	shortAM, err := NewAuthManager("ab", "", 100, "")
	if err != nil {
		t.Fatalf("Failed to create auth manager: %v", err)
	}
	shortKeys := shortAM.ListKeys()
	if len(shortKeys) != 1 {
		t.Errorf("Expected 1 key, got %d", len(shortKeys))
	}
	if len(shortKeys) == 1 && shortKeys[0].Key == "ab" {
		t.Errorf("short key returned in full: %q", shortKeys[0].Key)
	}
	if KeyFingerprint("ab") != shortKeys[0].Key {
		t.Errorf("fingerprint mismatch: %q vs %q", KeyFingerprint("ab"), shortKeys[0].Key)
	}
}

// Rate limiter state must evict inactive client IDs to keep memory use bounded.
func TestRateLimiterEvictsStaleEntries(t *testing.T) {
	rl := NewRateLimiter(100)

	current := time.Unix(1_700_000_000, 0)
	rl.now = func() time.Time { return current }

	for i := 0; i < 10; i++ {
		if !rl.Allow("10.0.0.1") {
			t.Fatalf("request %d for 10.0.0.1 should be allowed", i)
		}
	}
	if !rl.Allow("10.0.0.2") || !rl.Allow("10.0.0.3") {
		t.Fatal("requests for other clients should be allowed")
	}
	if len(rl.requests) != 3 {
		t.Fatalf("expected 3 tracked clients, got %d", len(rl.requests))
	}

	current = current.Add(2 * rl.window)
	if !rl.Allow("10.0.0.4") {
		t.Fatal("request after idle window should be allowed")
	}

	if _, exists := rl.requests["10.0.0.1"]; exists {
		t.Error("stale entry for 10.0.0.1 was not evicted")
	}
	if _, exists := rl.requests["10.0.0.2"]; exists {
		t.Error("stale entry for 10.0.0.2 was not evicted")
	}
	if _, exists := rl.requests["10.0.0.3"]; exists {
		t.Error("stale entry for 10.0.0.3 was not evicted")
	}
	if _, exists := rl.requests["10.0.0.4"]; !exists {
		t.Error("active client 10.0.0.4 should be tracked")
	}
}

// Audit fields must neutralize control characters in client-controlled data.
func TestAuditLoggerSanitizesControlCharacters(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "netsplain-audit-*.log")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	al, err := NewAuditLogger(tmpFile.Name())
	if err != nil {
		t.Fatalf("Failed to create audit logger: %v", err)
	}
	defer al.Close()

	injected := "GET /x HTTP/1.1\r\n2020-01-01T00:00:00Z [admin] 9.9.9.9 GET /admin 200 FORGED"
	al.Log(AuditEvent{
		Timestamp: time.Now(),
		ClientIP:  "192.168.1.1",
		Role:      string(RoleUser),
		Method:    "GET",
		Path:      "/api/test" + injected,

		StatusCode: 200,
		Duration:   "1ms",
	})

	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatalf("Failed to read audit log: %v", err)
	}

	lines := strings.Split(strings.TrimRight(string(content), "\n"), "\n")
	if len(lines) != 1 {
		t.Errorf("audit log injection: expected 1 line, got %d:\n%s", len(lines), string(content))
	}
	if strings.ContainsAny(string(content), "\r") {
		t.Error("audit log must not contain raw carriage returns")
	}
	if !strings.Contains(string(content), "192.168.1.1") {
		t.Error("log should contain client IP")
	}
}

// Audit files must be created with owner-only permissions, even when the path does not exist.
func TestAuditLogFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permission bits on Windows")
	}
	logPath := filepath.Join(t.TempDir(), "audit.log")
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("audit log must not exist before the logger creates it (stat err: %v)", err)
	}

	al, err := NewAuditLogger(logPath)
	if err != nil {
		t.Fatalf("Failed to create audit logger: %v", err)
	}
	defer al.Close()

	al.Log(AuditEvent{Timestamp: time.Now(), ClientIP: "1.2.3.4", Method: "GET", Path: "/x", StatusCode: 200, Duration: "1ms"})

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("audit log permissions = %o, want 600", perm)
	}
}

// A non-positive limit disables rate limiting: every request is allowed and
// nothing is recorded.
func TestRateLimiterNonPositiveLimitIsUnlimited(t *testing.T) {
	for _, limit := range []int{0, -1} {
		rl := NewRateLimiter(limit)
		for i := 0; i < 1000; i++ {
			if !rl.Allow("192.168.1.1") {
				t.Fatalf("limit %d: request %d was rejected; a non-positive limit must be unlimited", limit, i+1)
			}
		}
		if len(rl.requests) != 0 {
			t.Errorf("limit %d: unlimited limiter must not record requests, has %d entries", limit, len(rl.requests))
		}
	}

	rl := NewRateLimiter(1)
	if !rl.Allow("192.168.1.1") {
		t.Fatal("first request within a limit of 1 must be allowed")
	}
	if rl.Allow("192.168.1.1") {
		t.Error("second request within a limit of 1 must be rejected")
	}
}
