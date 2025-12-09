//go:build linux && cgo

package pcap

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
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
		if got := filterNeedsLoopback(tc.filter); got != tc.want {
			t.Errorf("filterNeedsLoopback(%q) = %v, want %v", tc.filter, got, tc.want)
		}
	}
}

func TestDrainPackets(t *testing.T) {
	t.Run("nil channel", func(t *testing.T) {
		done := make(chan struct{})
		go func() {
			drainPackets(nil, time.Minute)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("drainPackets(nil) did not return")
		}
	})

	t.Run("unblocks producer and returns on close", func(t *testing.T) {
		ch := make(chan gopacket.Packet, 1000)
		producerDone := make(chan struct{})
		go func() {
			defer close(producerDone)
			defer close(ch)
			for i := 0; i < 5000; i++ {
				ch <- gopacket.NewPacket(nil, gopacket.LayerTypeZero, gopacket.Default)
			}
		}()

		done := make(chan struct{})
		go func() {
			drainPackets(ch, time.Minute)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("drainPackets did not return after the producer closed the channel")
		}
		select {
		case <-producerDone:
		case <-time.After(5 * time.Second):
			t.Fatal("producer stayed blocked on a full channel")
		}
	})

	t.Run("bounded by timeout", func(t *testing.T) {
		ch := make(chan gopacket.Packet)
		start := time.Now()
		drainPackets(ch, 50*time.Millisecond)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("drainPackets ignored its timeout: took %v", elapsed)
		}
	})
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
}
