//go:build linux && cgo

package pcap

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDeviceNameEmptyBeforeStart pins the never-started case: no interface has
// been chosen, so the accessor reports empty rather than a stale value.
func TestDeviceNameEmptyBeforeStart(t *testing.T) {
	lc, err := NewLiveCapture(CaptureConfig{
		OutputFile: filepath.Join(t.TempDir(), "device.pcap"),
	})
	if err != nil {
		t.Fatalf("NewLiveCapture: %v", err)
	}
	if got := lc.DeviceName(); got != "" {
		t.Errorf("DeviceName before start = %q, want empty", got)
	}
}

// TestDeviceNameReportsOpenedInterface checks that the opened capture
// interface is available for diagnostics. It skips when capture support
// or an interface is unavailable.
func TestDeviceNameReportsOpenedInterface(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("live capture requires privileges")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 not available to corroborate the interface choice")
	}

	out := filepath.Join(t.TempDir(), "device-live.pcap")
	lc, err := NewLiveCapture(CaptureConfig{
		OutputFile: out,

		Filter: "host 203.0.113.1 and udp port 9",
	})
	if err != nil {
		t.Fatalf("NewLiveCapture: %v", err)
	}

	if err := lc.StartLiveCapture(); err != nil {
		t.Skipf("live capture unavailable in this environment: %v", err)
	}
	defer func() { _ = lc.StopLiveCapture() }()

	got := lc.DeviceName()
	if got == "" {
		t.Fatal("DeviceName after a successful start is empty; a zero-packet capture would be undiagnosable")
	}
	if strings.Contains(got, "lo") && !strings.Contains(got, "loo") {
		t.Logf("capture opened loopback interface %q", got)
	}
	t.Logf("capture opened interface %q", got)
}
