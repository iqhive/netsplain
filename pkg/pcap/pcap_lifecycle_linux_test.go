//go:build linux && cgo

package pcap

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// StopLiveCapture must be safe to call more than once.
func TestLiveCaptureStopTwiceDoesNotPanic(t *testing.T) {
	lc, err := NewLiveCapture(CaptureConfig{
		OutputFile:     filepath.Join(t.TempDir(), "double-stop.pcap"),
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	})
	if err != nil {
		t.Fatalf("Failed to create LiveCapture: %v", err)
	}

	if err := lc.StopLiveCapture(); err != nil {
		t.Fatalf("first StopLiveCapture failed: %v", err)
	}

	if err := lc.StopLiveCapture(); err != nil {
		t.Fatalf("second StopLiveCapture failed: %v", err)
	}
}

// A failed StartLiveCapture must release the output file and deactivate the
// capture, including when no device is available.
func TestLiveCaptureStartFailureReleasesCapture(t *testing.T) {
	lc, err := NewLiveCapture(CaptureConfig{
		OutputFile:     filepath.Join(t.TempDir(), "failed-start.pcap"),
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	})
	if err != nil {
		t.Fatalf("Failed to create LiveCapture: %v", err)
	}

	if err := lc.StartLiveCapture(); err == nil {
		_ = lc.StopLiveCapture()
		return
	}

	if lc.IsActive() {
		t.Error("capture is still active after a failed start")
	}
	if lc.file != nil {
		t.Error("output file handle leaked after a failed start")
	}
}

// Loopback detection must parse the host address, distinguishing ::1 from
// non-loopback literals such as 2001:db8::1.
func TestFilterNeedsLoopback(t *testing.T) {
	cases := []struct {
		filter string
		want   bool
	}{
		{"", false},
		{"host 127.0.0.1", true},
		{"host 127.0.0.53", true},
		{"host ::1", true},
		{"(tcp port 5201) and (host ::1)", true},
		{"(tcp port 5201) and (host 127.0.0.1)", true},
		{"src host 127.0.0.1", true},
		{"dst host ::1 and tcp", true},
		{"host 2001:db8::1", false},
		{"(tcp port 5201) and (host 2001:db8::1)", false},
		{"host 2001:db8::127.0.0.1", false},
		{"host 203.0.113.1", false},
		{"host localhost", true},
		{"LOCALHOST", true},
		{"tcp port 5201", false},
		{"tcp or udp", false},
		{"host", false},
		{"host not-an-ip", false},
		{"port 1271", false},
	}
	for _, tc := range cases {
		if got := FilterNeedsLoopback(tc.filter); got != tc.want {
			t.Errorf("FilterNeedsLoopback(%q) = %v, want %v", tc.filter, got, tc.want)
		}
	}
}

// StopLiveCapture on a capture that never started (no handle, no capture
// loop) must not block or panic, and must leave the capture inactive.
func TestLiveCaptureStopWithoutStart(t *testing.T) {
	lc, err := NewLiveCapture(CaptureConfig{
		OutputFile:     filepath.Join(t.TempDir(), "never-started.pcap"),
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	})
	if err != nil {
		t.Fatalf("Failed to create LiveCapture: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- lc.StopLiveCapture() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("StopLiveCapture: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("StopLiveCapture blocked without a running capture")
	}
	if lc.IsActive() {
		t.Error("capture reported active after StopLiveCapture")
	}
	// Nothing would stop it a second time.
	if err := lc.StartLiveCapture(); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("starting a stopped capture: %v, want a refusal", err)
	}
}

// Sync waits for the kernel to hand over packets that arrived before it
// was called: until the loop records a packet stamped after the call, or
// a read timeout on a quiet link. Without the wait the post-run analysis
// missed the last datagrams of a UDP download.
func TestLiveCaptureSyncAwaitsDelivery(t *testing.T) {
	busy, quiet := &tap{done: make(chan struct{})}, &tap{done: make(chan struct{})}
	lc := &LiveCapture{taps: []*tap{busy, quiet}}

	since := time.Now()
	busy.lastPacketNs.Store(since.Add(time.Millisecond).UnixNano())
	start := time.Now()
	go func() {
		time.Sleep(20 * time.Millisecond)
		quiet.lastPacketNs.Store(since.Add(time.Millisecond).UnixNano())
	}()
	lc.awaitDelivery(since, time.Minute)
	if waited := time.Since(start); waited < 20*time.Millisecond || waited > 10*time.Second {
		t.Fatalf("awaitDelivery returned after %v, want once both interfaces recorded a newer packet", waited)
	}

	quiet.lastPacketNs.Store(since.Add(-time.Millisecond).UnixNano())
	start = time.Now()
	lc.awaitDelivery(since, 60*time.Millisecond)
	if waited := time.Since(start); waited < 60*time.Millisecond {
		t.Fatalf("awaitDelivery returned after %v with no packet newer than the call", waited)
	}

	close(quiet.done)
	start = time.Now()
	lc.awaitDelivery(since, time.Minute)
	if waited := time.Since(start); waited > 10*time.Second {
		t.Fatalf("awaitDelivery waited %v after the capture loop exited", waited)
	}
}
