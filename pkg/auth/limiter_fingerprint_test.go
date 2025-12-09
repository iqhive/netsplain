package auth

import "testing"

// The rejection path is reachable without a key and must be allocation-free
// under the global lock.
func TestRateLimiterRejectionDoesNotAllocate(t *testing.T) {
	rl := NewRateLimiter(50)
	for i := 0; i < 50; i++ {
		if !rl.Allow("10.0.0.1") {
			t.Fatalf("request %d rejected below the limit", i)
		}
	}
	if rl.Allow("10.0.0.1") {
		t.Fatal("request above the limit accepted")
	}
	allocs := testing.AllocsPerRun(100, func() { rl.Allow("10.0.0.1") })
	if allocs > 0 {
		t.Fatalf("rejected request allocates %.1f times, want 0", allocs)
	}
}

func TestKeyFingerprintIsStableAndOpaque(t *testing.T) {
	a, b := KeyFingerprint("secret12"), KeyFingerprint("secret12")
	if a != b || a == "" || a == "secret12" || len(a) > 24 {
		t.Fatalf("fingerprint %q / %q", a, b)
	}
	if KeyFingerprint("") != "" {
		t.Fatal("empty key must have an empty fingerprint")
	}
}
