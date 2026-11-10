package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
)

// The automatic capture's ring comes from the role's defaults, resized by
// the --pcap-* rotation flags; 0 keeps a default, and a resized ring
// without --pcap-pinned-mb takes its default pinned share (half).
func TestAutoRotationFlags(t *testing.T) {
	rot := autoRotation(newTestConfig(t, nil), "netsplain_server_", pcap.DefaultServerRotation())
	def := pcap.DefaultServerRotation()
	if rot.Dir != os.TempDir() || rot.Prefix != "netsplain_server_" || rot.SegmentBytes != def.SegmentBytes ||
		rot.BudgetBytes != def.BudgetBytes || rot.PinnedBudgetBytes != def.PinnedBudgetBytes || rot.RotateInterval != def.RotateInterval {
		t.Fatalf("defaults: %+v", rot)
	}

	rot = autoRotation(newTestConfig(t, map[string]interface{}{
		"pcap-segment-mb": 8, "pcap-ring-mb": 64, "pcap-rotate-seconds": 30,
	}), "netsplain_client_ipv4_", pcap.DefaultClientRotation())
	if rot.SegmentBytes != 8<<20 || rot.BudgetBytes != 64<<20 || rot.PinnedBudgetBytes != 0 || rot.RotateInterval != 30*time.Second {
		t.Fatalf("overrides: %+v", rot)
	}

	dir := t.TempDir()
	rot = autoRotation(newTestConfig(t, map[string]interface{}{"pcap-pinned-mb": 10, "pcap-dir": dir}), "x_", pcap.DefaultClientRotation())
	if rot.PinnedBudgetBytes != 10<<20 || rot.BudgetBytes != pcap.DefaultClientRotation().BudgetBytes || rot.Dir != dir {
		t.Fatalf("pinned override: %+v", rot)
	}
}

// The end-of-run line says where the segments and the index are and how
// to change or avoid the capture; a capture that kept nothing says nothing.
func TestDescribeRing(t *testing.T) {
	if line := describeRing("Server packet capture", nil); line != "" {
		t.Errorf("nil summary: %q", line)
	}
	if line := describeRing("Server packet capture", &pcap.RingSummary{}); line != "" {
		t.Errorf("empty capture: %q", line)
	}
	sum := &pcap.RingSummary{
		Dir: "/tmp", IndexPath: "/tmp/netsplain_server_x.index.json", Segments: 3, Bytes: 3 << 20,
		Pinned: 1, PinnedBytes: 1 << 20, Evicted: 2, EvictedBytes: 2 << 20,
		Config: pcap.RotationConfig{Prefix: "netsplain_server_", BudgetBytes: 256 << 20, PinnedBudgetBytes: 128 << 20},
	}
	line := describeRing("Server packet capture", sum)
	for _, want := range []string{"3 segments", "1 pinned", filepath.Join("/tmp", "netsplain_server_*.pcap"), "/tmp/netsplain_server_x.index.json",
		"2 older segments", "256 MB", "--pcap-ring-mb", "--pcap FILE", "--pcap-auto=false"} {
		if !strings.Contains(line, want) {
			t.Errorf("ring line %q lacks %q", line, want)
		}
	}
}

func TestDescribeSavedCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mine.pcap")
	if err := os.WriteFile(path, make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	if line := describeSavedCapture("IPv4 packet capture", path); !strings.Contains(line, path) || strings.Contains(line, "automatic") {
		t.Errorf("saved-capture line %q", line)
	}
}

type pinRecorder struct {
	from, to time.Time
	class    pcap.PinClass
	reason   string
	calls    int
}

func (p *pinRecorder) PinPCAPCapture(from, to time.Time, class pcap.PinClass, reason string) {
	p.from, p.to, p.class, p.reason = from, to, class, reason
	p.calls++
}

// A pass whose problem detector fired, or that ran an investigation, pins
// its capture from the start of the pass; a clean pass pins nothing.
func TestPinRunCapture(t *testing.T) {
	start := time.Now().Add(-time.Minute)
	var rec pinRecorder
	pinRunCapture(&rec, start, nil, 0)
	if rec.calls != 0 {
		t.Fatal("a clean pass pinned its capture")
	}
	pinRunCapture(&rec, start, []common.DetectedProblem{{Kind: "tfo_stall"}}, 2)
	if rec.calls != 1 || !rec.from.Equal(start) || rec.to.Before(start) || rec.class != pcap.PinInvestigation ||
		rec.reason != "problem: tfo_stall; 2 investigation results" {
		t.Fatalf("pin %+v", rec)
	}
	if got := runPinReason(nil, 1); got != "1 investigation results" {
		t.Errorf("--investigate pass reason %q", got)
	}
}

// A capture that cannot start says what the platform needs.
func TestCaptureFailureReason(t *testing.T) {
	for _, tc := range []struct {
		goos, err, want string
	}{
		{"linux", "eth0: You don't have permission to capture on that device (socket: Operation not permitted)", "root or CAP_NET_RAW"},
		{"darwin", "(cannot open BPF device) /dev/bpf0: Permission denied", "/dev/bpf*"},
		{"windows", "couldn't load wpcap.dll", "Npcap (https://npcap.com)"},
		{"windows", "Error opening adapter: Access is denied.  (5)", "administrator rights"},
		{"linux", "no capture device found", "--log-level debug"},
	} {
		if got := captureFailureReason(tc.goos, errors.New(tc.err)); !strings.Contains(got, tc.want) {
			t.Errorf("%s %q: %q, want it to contain %q", tc.goos, tc.err, got, tc.want)
		}
	}
}
