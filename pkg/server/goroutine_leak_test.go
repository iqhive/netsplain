package server

import (
	"runtime"
	"testing"
	"time"
)

// Stop must terminate the UDP session janitor so repeated Start/Stop cycles
// return to the baseline goroutine count.
func TestServerStopReleasesUDPCleanupGoroutine(t *testing.T) {
	runtime.GC()
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()

	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Skipf("could not start server: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		now := runtime.NumGoroutine()
		if now <= before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server leaks goroutines: %d running after Stop, baseline was %d", now, before)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
