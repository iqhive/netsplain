//go:build linux && cgo

package pcap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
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
	taps := []*tap{busy, quiet}
	lc := &LiveCapture{PacketCapture: &PacketCapture{active: true}}

	since := time.Now()
	busy.lastPacketNs.Store(since.Add(time.Millisecond).UnixNano())
	start := time.Now()
	go func() {
		time.Sleep(20 * time.Millisecond)
		quiet.lastPacketNs.Store(since.Add(time.Millisecond).UnixNano())
	}()
	lc.awaitDelivery(taps, since, time.Minute)
	if waited := time.Since(start); waited < 20*time.Millisecond || waited > 10*time.Second {
		t.Fatalf("awaitDelivery returned after %v, want once both interfaces recorded a newer packet", waited)
	}

	quiet.lastPacketNs.Store(since.Add(-time.Millisecond).UnixNano())
	start = time.Now()
	lc.awaitDelivery(taps, since, 60*time.Millisecond)
	if waited := time.Since(start); waited < 60*time.Millisecond {
		t.Fatalf("awaitDelivery returned after %v with no packet newer than the call", waited)
	}

	close(quiet.done)
	start = time.Now()
	lc.awaitDelivery(taps, since, time.Minute)
	if waited := time.Since(start); waited > 10*time.Second {
		t.Fatalf("awaitDelivery waited %v after the capture loop exited", waited)
	}

	// Reading an interface that is gone fails, and can still bring its last packets.
	gone := &tap{done: make(chan struct{})}
	gone.failing.Store(true)
	start = time.Now()
	lc.awaitLast([]*tap{gone})
	if waited := time.Since(start); waited < deliveryTimeout {
		t.Errorf("a tap that fails is closed after %v, want %v", waited, deliveryTimeout)
	}
	// Such an interface does not hold up the analysis of the others.
	lc.taps, lc.started = []*tap{gone}, true
	shortest := time.Minute
	for range 5 {
		start = time.Now()
		_, _ = lc.Sync() // there is no file
		shortest = min(shortest, time.Since(start))
	}
	if shortest >= deliveryTimeout {
		t.Errorf("Sync waits at least %v for an interface that is down", shortest)
	}
}

// One write can take longer than the capture is patient. The caller has to wait for it
// anyway, and after it the loops need their time all the same.
func TestLiveCaptureAfterALongWrite(t *testing.T) {
	loop := &tap{done: make(chan struct{})}
	lc := &LiveCapture{PacketCapture: &PacketCapture{active: true}, patience: deliveryTimeout / 2}
	lc.mutex.Lock() // as a write does
	go func() {
		time.Sleep(2 * deliveryTimeout)
		lc.mutex.Unlock()
		time.Sleep(deliveryTimeout / 5)
		loop.lastPacketNs.Store(time.Now().UnixNano())
	}()
	lc.awaitDelivery([]*tap{loop}, time.Now(), deliveryTimeout)
	if loop.lastPacketNs.Load() == 0 {
		t.Error("it does not wait for the packets that came in during the write")
	}
}

// onSlowDrive starts a capture of count packets from a file. It writes a hundred at a
// time, and each new segment takes as long as stall says.
func onSlowDrive(t *testing.T, count int, stall, patience time.Duration) *LiveCapture {
	t.Helper()
	lc, err := NewLiveCapture(CaptureConfig{
		RingBufferSize: 100, // it writes when this is full
		Rotation:       &RotationConfig{SegmentBytes: 4 << 10, BudgetBytes: 4 << 20, Dir: t.TempDir(), Prefix: "netsplain_test_"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lc.patience = patience
	lc.remote = func(*os.File) bool { // it is asked for each segment
		time.Sleep(stall)
		return false
	}
	tp := offlineTap(t, layers.LinkTypeEthernet, 0, count, 1)
	lc.linkType = tp.linkType
	lc.SetLinkType(lc.linkType)
	if err := lc.Start(); err != nil {
		t.Fatal(err)
	}
	lc.started = true // the tap is not one of StartLiveCapture
	lc.read(tp)
	return lc
}

// A slow drive holds up the loop that reads the packets for longer than the kernel
// takes to hand them over. Sync and a stop still wait for those that have arrived.
func TestLiveCaptureOnASlowDrive(t *testing.T) {
	const count = 400
	for name, end := range map[string]func(lc *LiveCapture) error{
		"stop": (*LiveCapture).StopLiveCapture,
		"sync": func(lc *LiveCapture) error {
			_, err := lc.Sync()
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			lc := onSlowDrive(t, count, deliveryTimeout, lateRoom)
			if err := end(lc); err != nil {
				t.Fatal(err)
			}
			if n, _ := lc.GetStats(); n != count {
				t.Errorf("%d packets are written, want all %d", n, count)
			}
			if err := lc.StopLiveCapture(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A drive that stays that slow does not hold up the end of a test for good.
func TestLiveCaptureGivesUpOnASlowDrive(t *testing.T) {
	const count = 4000 // which would take more than four seconds
	lc := onSlowDrive(t, count, deliveryTimeout/3, deliveryTimeout/2)
	if _, err := lc.Sync(); err != nil {
		t.Fatal(err)
	}
	if n, _ := lc.GetStats(); n == 0 || n == count {
		t.Errorf("Sync returns once %d of %d packets are written, want some", n, count)
	}
	if err := lc.StopLiveCapture(); err != nil {
		t.Fatal(err)
	}
}
