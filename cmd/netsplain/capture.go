// Command netsplain runs network measurements from the command line.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/pcap"
)

// autoRotation is the ring of an automatic capture of kind prefix: def
// (pcap.DefaultServerRotation or DefaultClientRotation) in --pcap-dir (the
// temp directory by default) with the --pcap-segment-mb, --pcap-ring-mb, --pcap-pinned-mb and
// --pcap-rotate-seconds overrides (0 keeps the default).
func autoRotation(cfg *config.Config, prefix string, def pcap.RotationConfig) pcap.RotationConfig {
	rot := def
	rot.Dir = os.TempDir()
	if cfg.PCAPDir != nil && cfg.PCAPDir() != "" {
		rot.Dir = cfg.PCAPDir()
	}
	rot.Prefix = prefix
	if v := intFlag(cfg.PCAPSegmentMB); v > 0 {
		rot.SegmentBytes = int64(v) << 20
	}
	if v := intFlag(cfg.PCAPRingMB); v > 0 {
		rot.BudgetBytes = int64(v) << 20
		if intFlag(cfg.PCAPPinnedMB) == 0 {
			rot.PinnedBudgetBytes = 0
		}
	}
	if v := intFlag(cfg.PCAPPinnedMB); v > 0 {
		rot.PinnedBudgetBytes = int64(v) << 20
	}
	if v := intFlag(cfg.PCAPRotateSeconds); v > 0 {
		rot.RotateInterval = time.Duration(v) * time.Second
	}
	return rot
}

func intFlag(f func() int) int {
	if f == nil {
		return 0
	}
	return f()
}

// describeRing is the line that tells the user where an automatic capture
// is, or "" when it kept nothing.
func describeRing(what string, sum *pcap.RingSummary) string {
	if sum == nil || sum.Segments == 0 {
		return ""
	}
	pinned := ""
	if sum.Pinned > 0 {
		pinned = fmt.Sprintf(", %d pinned (%.1f MB)", sum.Pinned, mb(sum.PinnedBytes))
	}
	evicted := ""
	if sum.Evicted > 0 {
		evicted = fmt.Sprintf("; %d older segments (%.1f MB) were rotated out", sum.Evicted, mb(sum.EvictedBytes))
	}
	return fmt.Sprintf("%s (automatic): %d segments, %.1f MB%s, in %s%s; index %s. Each kind keeps %.0f MB (pinned up to %.0f MB); --pcap-ring-mb resizes it, --pcap FILE keeps one file, --pcap-auto=false turns it off",
		what, sum.Segments, mb(sum.Bytes), pinned, filepath.Join(sum.Dir, sum.Config.Prefix+"*.pcap"), evicted,
		sum.IndexPath, mb(sum.Config.BudgetBytes), mb(sum.Config.PinnedBudgetBytes))
}

func mb(n int64) float64 { return float64(n) / (1 << 20) }

// describeSavedCapture is the line that tells the user where a --pcap
// capture file is.
func describeSavedCapture(what, path string) string {
	size := ""
	if info, err := os.Stat(path); err == nil {
		size = fmt.Sprintf(" (%.1f MB)", mb(info.Size()))
	}
	return fmt.Sprintf("%s saved to %s%s", what, path, size)
}

// pinRunCapture pins an address pass's capture segments when its problem
// detector fired or an investigation ran: that run's packets are the
// evidence its report refers to, so they must outlive the ring.
func pinRunCapture(c interface {
	PinPCAPCapture(from, to time.Time, class pcap.PinClass, reason string)
}, from time.Time, problems []common.DetectedProblem, investigations int) {
	reason := runPinReason(problems, investigations)
	if reason == "" {
		return
	}
	c.PinPCAPCapture(from, time.Now(), pcap.PinInvestigation, reason)
}

// runPinReason names why a run's capture is pinned, or "" when it is not.
func runPinReason(problems []common.DetectedProblem, investigations int) string {
	if len(problems) == 0 && investigations == 0 {
		return ""
	}
	var parts []string
	if len(problems) > 0 {
		kinds := make([]string, 0, len(problems))
		for _, p := range problems {
			kinds = append(kinds, p.Kind)
		}
		parts = append(parts, "problem: "+strings.Join(kinds, ", "))
	}
	if investigations > 0 {
		parts = append(parts, fmt.Sprintf("%d investigation results", investigations))
	}
	return strings.Join(parts, "; ")
}

func logCaptureFailure(auto bool, err error) {
	if auto {
		iqlog.Debugf("Automatic PCAP capture skipped: %v", err)
		return
	}
	iqlog.Errorf("Failed to start PCAP capture: %v", err)
}
