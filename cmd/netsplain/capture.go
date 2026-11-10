package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

// autoCaptureNotice says once per run that the automatic capture could
// not start (a dual-stack client tries once per address).
var autoCaptureNotice sync.Once

// logCaptureFailure reports a capture that could not start: an error when
// the user asked for one with --pcap. The automatic capture is expected to
// be unavailable without privileges, so its failure is one info line,
// which says what goes missing (analysis, "" for nothing more), with the
// details at debug: without it a run would skip its capture analysis
// without a word.
func logCaptureFailure(auto bool, err error, missing string) {
	if !auto {
		iqlog.Errorf("Failed to start PCAP capture: %v", err)
		return
	}
	iqlog.Debugf("Automatic PCAP capture skipped: %v", err)
	autoCaptureNotice.Do(func() { iqlog.Infof("%s", autoCaptureFailure(err, missing)) })
}

// autoCaptureFailure words the automatic capture's failure.
func autoCaptureFailure(err error, missing string) string {
	line := "No packet capture: " + captureFailureReason(runtime.GOOS, err)
	if missing != "" {
		line += ", so " + missing + " is skipped"
	}
	return line
}

// captureFailureReason says why a live capture could not start on goos, in
// that platform's terms: what it needs when the error is a refused
// permission (or, on Windows, Npcap missing), otherwise where to look.
func captureFailureReason(goos string, err error) string {
	msg := strings.ToLower(err.Error())
	denied := errors.Is(err, os.ErrPermission) || strings.Contains(msg, "permission") ||
		strings.Contains(msg, "not permitted") || strings.Contains(msg, "access is denied")
	switch {
	case goos == "windows" && strings.Contains(msg, "wpcap.dll"):
		return "it needs Npcap (https://npcap.com)"
	case denied && goos == "windows":
		return "it needs administrator rights (Npcap was installed for administrators only)"
	case denied && goos == "darwin":
		return "it needs root, or read access to /dev/bpf* (as Wireshark's ChmodBPF grants)"
	case denied:
		return "it needs root or CAP_NET_RAW"
	}
	return "it could not be started (--log-level debug shows why)"
}
