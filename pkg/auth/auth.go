package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
)

type Role string

const (
	RoleUser  Role = "user"
	RoleAdmin Role = "admin"
)

type APIKey struct {
	Key         string
	Role        Role
	Description string
	CreatedAt   time.Time
	LastUsed    time.Time
	UsageCount  int64
}

type RateLimiter struct {
	requests    map[string][]time.Time
	mu          sync.RWMutex
	limit       int
	window      time.Duration
	lastCleanup time.Time
	// now can be overridden in tests to control the passage of time.
	now func() time.Time
}

type AuditLogger struct {
	file   *os.File
	mu     sync.Mutex
	enable bool
}

type AuthManager struct {
	keys        map[string]*APIKey
	rateLimiter *RateLimiter
	auditLogger *AuditLogger
	mu          sync.RWMutex
}

type AuditEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	ClientIP   string    `json:"client-ip"`
	APIKey     string    `json:"api-key-prefix"`
	Role       string    `json:"role"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	StatusCode int       `json:"status-code"`
	UserAgent  string    `json:"user-agent"`
	Duration   string    `json:"duration"`
	Error      string    `json:"error,omitempty"`
}

// NewRateLimiter limits each client IP to requestsPerMinute requests per
// sliding minute. A requestsPerMinute of zero or less disables rate limiting:
// every request is allowed and nothing is recorded.
func NewRateLimiter(requestsPerMinute int) *RateLimiter {
	return &RateLimiter{
		requests: make(map[string][]time.Time),
		limit:    requestsPerMinute,
		window:   time.Minute,
		now:      time.Now,
	}
}

// Allow reports whether clientIP may make another request now, recording it
// if so. With a non-positive limit (unlimited) it always returns true.
func (rl *RateLimiter) Allow(clientIP string) bool {
	if rl.limit <= 0 {
		return true
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := rl.now()
	cutoff := now.Add(-rl.window)

	if now.Sub(rl.lastCleanup) >= rl.window {
		for ip, reqs := range rl.requests {
			if len(reqs) == 0 || reqs[len(reqs)-1].Before(cutoff) {
				delete(rl.requests, ip)
			}
		}
		rl.lastCleanup = now
	}

	requests := rl.requests[clientIP]
	expired := 0
	for expired < len(requests) && !requests[expired].After(cutoff) {
		expired++
	}
	requests = requests[expired:]

	if len(requests) >= rl.limit {
		rl.requests[clientIP] = requests
		return false
	}

	if expired > 0 && cap(requests) > 2*rl.limit {
		requests = append(make([]time.Time, 0, len(requests)+1), requests...)
	}
	rl.requests[clientIP] = append(requests, now)
	return true
}

// NewAuditLogger opens the audit log for appending. An empty path disables logging.
func NewAuditLogger(logPath string) (*AuditLogger, error) {
	if logPath == "" {
		return &AuditLogger{enable: false}, nil
	}

	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to open audit log file: %w", err)
	}

	return &AuditLogger{
		file:   file,
		enable: true,
	}, nil
}

// sanitizeLogField replaces control characters (including newlines) so that
// attacker-controlled request data cannot forge or corrupt audit log lines.
func sanitizeLogField(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// Log appends one request event when audit logging is enabled.
func (al *AuditLogger) Log(event AuditEvent) {
	if !al.enable {
		return
	}

	al.mu.Lock()
	defer al.mu.Unlock()

	logLine := fmt.Sprintf("%s [%s] %s %s %s %d %s %s %q\n",
		event.Timestamp.Format(time.RFC3339),
		sanitizeLogField(string(event.Role)),
		sanitizeLogField(event.ClientIP),
		sanitizeLogField(event.Method),
		sanitizeLogField(event.Path),
		event.StatusCode,
		sanitizeLogField(event.Duration),
		sanitizeLogField(event.APIKey),
		sanitizeLogField(event.UserAgent),
	)

	if event.Error != "" {
		logLine = fmt.Sprintf("%s ERROR: %s\n", logLine[:len(logLine)-1], sanitizeLogField(event.Error))
	}

	if _, err := al.file.WriteString(logLine); err != nil {
		iqlog.Errorf("Failed to write audit log: %v", err)
	}
}

// Close releases the audit log file when logging is enabled.
func (al *AuditLogger) Close() error {
	if !al.enable || al.file == nil {
		return nil
	}
	return al.file.Close()
}

// NewAuthManager sets up the user and admin credentials, per-client rate limiting and audit logging.
func NewAuthManager(userKey, adminKey string, rateLimit int, auditLogPath string) (*AuthManager, error) {
	auditLogger, err := NewAuditLogger(auditLogPath)
	if err != nil {
		return nil, err
	}

	am := &AuthManager{
		keys:        make(map[string]*APIKey),
		rateLimiter: NewRateLimiter(rateLimit),
		auditLogger: auditLogger,
	}

	if userKey != "" {
		am.keys[userKey] = &APIKey{
			Key:         userKey,
			Role:        RoleUser,
			Description: "Default user API key",
			CreatedAt:   time.Now(),
		}
	}

	if adminKey != "" {
		am.keys[adminKey] = &APIKey{
			Key:         adminKey,
			Role:        RoleAdmin,
			Description: "Default admin API key",
			CreatedAt:   time.Now(),
		}
	}

	return am, nil
}

// ValidateKey looks up a key and records its use when the lookup succeeds.
func (am *AuthManager) ValidateKey(key string) (*APIKey, bool) {
	am.mu.Lock()
	defer am.mu.Unlock()

	apiKey, exists := am.keys[key]
	if !exists {
		return nil, false
	}

	apiKey.LastUsed = time.Now()
	apiKey.UsageCount++

	keyCopy := *apiKey
	return &keyCopy, true
}

// GenerateAPIKey creates a random key, associates it with the given role and returns the credential.
func (am *AuthManager) GenerateAPIKey(role Role, description string) (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	key := hex.EncodeToString(bytes)

	am.mu.Lock()
	defer am.mu.Unlock()

	am.keys[key] = &APIKey{
		Key:         key,
		Role:        role,
		Description: description,
		CreatedAt:   time.Now(),
	}

	return key, nil
}

// RevokeKey removes a registered key and reports whether it existed.
func (am *AuthManager) RevokeKey(key string) bool {
	am.mu.Lock()
	defer am.mu.Unlock()

	if _, exists := am.keys[key]; exists {
		delete(am.keys, key)
		return true
	}
	return false
}

// ListKeys returns copies of the registered key records with the credentials masked.
func (am *AuthManager) ListKeys() []*APIKey {
	am.mu.RLock()
	defer am.mu.RUnlock()

	keys := make([]*APIKey, 0, len(am.keys))
	for _, key := range am.keys {
		keyCopy := *key

		keyCopy.Key = KeyFingerprint(keyCopy.Key)
		keys = append(keys, &keyCopy)
	}
	return keys
}

// KeyFingerprint returns a short, non-reversible identifier for an API key
// (the first 12 hex digits of its SHA-256), suitable for logs and listings.
func KeyFingerprint(key string) string {
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return "sha256:" + hex.EncodeToString(sum[:6])
}

// CheckRateLimit reports whether the rate limiter admits a request from clientIP.
func (am *AuthManager) CheckRateLimit(clientIP string) bool {
	return am.rateLimiter.Allow(clientIP)
}

// LogAudit records a request using the configured audit logger.
func (am *AuthManager) LogAudit(event AuditEvent) {
	am.auditLogger.Log(event)
}

// Close releases the audit log file when logging is enabled.
func (am *AuthManager) Close() error {
	return am.auditLogger.Close()
}

// GetClientIP returns the IP of the direct peer. The X-Forwarded-For and
// X-Real-IP headers are deliberately ignored: they are client-controlled and
// trusting them would allow bypassing rate limits and forging audit entries.
func GetClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// SecureCompare compares equal-length credentials in constant time.
func SecureCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
