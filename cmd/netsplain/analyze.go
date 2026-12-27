// Command netsplain runs network measurements from the command line.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzers"
)

// analysisFactories and pairFactories are the analyzers that run; tests
// replace them.
var (
	analysisFactories = analyzers.Single
	pairFactories     = analyzers.Pair
)

// analysisOut is where the offline mode writes its report.
var analysisOut io.Writer = os.Stdout

// pcapAnalysisDocument is the offline mode's JSON output and export file.
type pcapAnalysisDocument struct {
	PCAPAnalysis []common.PCAPAnalysis `json:"pcap_analysis"`
}

// runAnalyzePCAP is the offline mode (--analyze-pcap): it analyzes the
// captures the flag names, prints the report (only the JSON document with
// --json), writes --export-results, and returns the exit status: 1 when
// nothing could be analyzed or the report could not be written, else 0.
// Findings never change it.
func runAnalyzePCAP(cfg *config.Config) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	analyses, err := analyzeCaptures(ctx, cfg)
	if err != nil {
		iqlog.Errorf("PCAP analysis: %v", err)
		return 1
	}
	doc := pcapAnalysisDocument{PCAPAnalysis: analyses}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		iqlog.Errorf("PCAP analysis: encoding the report: %v", err)
		return 1
	}
	var lost error
	switch {
	case cfg.JSONOutput():
		_, lost = fmt.Fprintln(analysisOut, string(data))

	default:
		printBanner()
		if s := common.FormatPCAPAnalysis(analyses, true); s != "" {
			_, lost = fmt.Fprint(analysisOut, s)
		}
	}
	status := 0
	if lost != nil {
		iqlog.Errorf("Failed to write the PCAP analysis: %v", lost)
		status = exitNoResult
	}
	if path := cfg.ExportResults(); path != "" {
		if dir := filepath.Dir(path); dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				iqlog.Errorf("Failed to export the PCAP analysis to %s: %v", path, err)
				return exitNoResult
			}
		}
		switch err := os.WriteFile(path, append(data, '\n'), 0o600); {
		case err != nil:
			iqlog.Errorf("Failed to export the PCAP analysis to %s: %v", path, err)
			return exitNoResult

		case !cfg.JSONOutput():
			fmt.Fprintf(analysisOut, "\nPCAP analysis exported to %s\n", path)
		}
	}
	return status
}

// analyzeCaptures resolves --analyze-pcap (and --analyze-pcap-peer) and
// analyzes every capture it names. It fails only when nothing could be
// analyzed.
func analyzeCaptures(ctx context.Context, cfg *config.Config) ([]common.PCAPAnalysis, error) {
	opts, err := analysisOptions(cfg)
	if err != nil {
		return nil, err
	}
	path := cfg.AnalyzePCAP()
	inputs, err := analyze.ResolveInputs(path, opts.From, opts.To)
	if err != nil {
		return nil, err
	}
	if peerPath := cfg.AnalyzePCAPPeer(); peerPath != "" {
		peers, err := analyze.ResolveInputs(peerPath, opts.From, opts.To)
		if err != nil {
			return nil, err
		}
		for _, side := range []struct {
			path string
			n    int
		}{{path, len(inputs)}, {peerPath, len(peers)}} {
			if side.n != 1 {
				return nil, fmt.Errorf("--analyze-pcap-peer needs one capture on each side; %s holds %d", side.path, side.n)
			}
		}
		local, peer := inputs[0], peers[0]
		local.Label, peer.Label = "capture", "peer capture"

		popts := opts
		popts.LocalAddrs, popts.UseHostAddrs = nil, false
		return analyze.AnalyzePair(ctx, local, peer, opts, popts)
	}
	var out []common.PCAPAnalysis
	var failures []string
	for _, in := range inputs {
		a, err := analyze.Analyze(ctx, in, opts)
		if err != nil {
			msg := err.Error()
			if !strings.Contains(msg, in.Source) {
				msg = in.Source + ": " + msg
			}
			failures = append(failures, msg)
			continue
		}
		out = append(out, *a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nothing could be analyzed: %s", strings.Join(failures, "; "))
	}
	for _, f := range failures {
		iqlog.Errorf("PCAP analysis of %s", f)
	}
	return out, nil
}

// analysisOptions are the offline mode's options: the window, the local
// addresses (this host's interfaces when none are given), and every
// registered analyzer.
func analysisOptions(cfg *config.Config) (analyze.Options, error) {
	from, to, err := cfg.AnalyzePCAPWindow()
	if err != nil {
		return analyze.Options{}, err
	}
	local, err := cfg.AnalyzePCAPLocalAddrs()
	if err != nil {
		return analyze.Options{}, err
	}
	return analyze.Options{
		From: from, To: to,
		LocalAddrs:    local,
		UseHostAddrs:  len(local) == 0,
		Analyzers:     analysisFactories(),
		PairAnalyzers: pairFactories(),
	}, nil
}

// captureSyncer is the part of the client the post-run analysis needs.
type captureSyncer interface {
	SyncPCAPCapture() ([]string, error)
}

// serverPorts are the server ports the run's tests used, to label flows.
type serverPorts struct {
	TCP, TLS, UDP, QUIC, MPQUIC, DNS int
	UseTLS                           bool
}

// analyzeAddressCapture analyzes an address pass's own capture, from the
// pass start (from) until now, labelling flows with the pass's tests and
// investigations. It returns nil when there is no capture or it cannot be
// read; the run goes on either way.
func analyzeAddressCapture(ctx context.Context, c captureSyncer, label, addr string, from time.Time, results, investigations []common.TestResult, ports serverPorts) *common.PCAPAnalysis {
	files, err := c.SyncPCAPCapture()
	if err != nil {
		iqlog.Debugf("PCAP analysis: syncing the %s capture: %v", label, err)
	}
	if len(files) == 0 {
		return nil
	}
	in := analyze.FileInput(label+" client capture", files...)
	in.Source = captureSource(files)
	opts := analyze.Options{
		From:         from,
		To:           time.Now(),
		UseHostAddrs: true,
		MaxBytes:     analyze.DefaultAutoMaxBytes,
		Labels:       captureFlowLabels(results, investigations, ports),
		Analyzers:    analysisFactories(),
	}
	a, err := analyze.Analyze(ctx, in, opts)
	if err != nil {
		iqlog.Debugf("PCAP analysis of the %s capture: %v", label, err)
		return nil
	}
	a.Address = addr
	return a
}

// captureSource names what the post-run analysis read: the --pcap file, or
// the glob of the rotating capture's segments.
func captureSource(files []string) string {
	if len(files) == 1 {
		return files[0]
	}
	dir, name := filepath.Split(files[0])
	if i := strings.LastIndexByte(name, '_'); i > 0 {
		return filepath.Join(dir, name[:i]+"_*.pcap")
	}
	return filepath.Join(dir, "*.pcap")
}

// captureFlowLabels labels the capture's flows with the tests and
// investigations that made them: exact client addresses (from each TCP
// stream's diagnostics) first, then each investigation's time window (its
// flows reset and TTL-limit on purpose, so they must not read as loss),
// then each test's server port and time window.
func captureFlowLabels(results, investigations []common.TestResult, ports serverPorts) []analyze.FlowLabel {
	var exact, windows, invs []analyze.FlowLabel
	add := func(r *common.TestResult, label string) {
		for _, s := range r.TCPStreams {
			if ap, err := netip.ParseAddrPort(s.LocalAddr); err == nil {
				exact = append(exact, analyze.FlowLabel{Label: label, Proto: 6,
					Local: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())})
			}
		}
		proto, port, ok := testFlowPort(r.Type, ports)
		if !ok || (r.StartTime.IsZero() && r.EndTime.IsZero()) {
			return
		}
		windows = append(windows, analyze.FlowLabel{Label: label, Proto: proto, ServerPort: port, From: r.StartTime, To: r.EndTime})
	}
	for i := range results {
		r := &results[i]
		label := strings.TrimSpace(string(r.Type) + " " + string(r.Size))
		add(r, label)
		if r.Download != nil {
			add(r.Download, label)
		}
	}
	for i := range investigations {
		r := &investigations[i]
		if r.Investigation == nil || (r.StartTime.IsZero() && r.EndTime.IsZero()) {
			continue
		}
		invs = append(invs, analyze.FlowLabel{Label: r.Investigation.Mode + " investigation", Investigation: true,
			From: r.StartTime, To: r.EndTime})
	}
	return append(append(exact, invs...), windows...)
}

// testFlowPort is the protocol and server port a test's flows use; ok is
// false for tests whose flows the capture does not hold or cannot tell
// apart. Bufferbloat runs load and probe flows on several ports: port 0
// matches any within its window.
func testFlowPort(t common.TestType, p serverPorts) (proto uint8, port uint16, ok bool) {
	switch t {
	case common.TCPTest:
		if p.UseTLS {
			return 6, uint16(p.TLS), true
		}
		return 6, uint16(p.TCP), true
	case common.TCPFastOpenTest:
		return 6, uint16(p.TCP), true
	case common.TLSFastOpenTest:
		return 6, uint16(p.TLS), true
	case common.UDPTest, common.MTUTest, common.QoSTest:
		return 17, uint16(p.UDP), true
	case common.QUICTest:
		return 17, uint16(p.QUIC), true
	case common.MPQUICTest:
		return 17, uint16(p.MPQUIC), true
	case common.DNSTest:
		return 17, uint16(p.DNS), true
	case common.BufferbloatTest:
		return 0, 0, true
	}
	return 0, 0, false
}

// analysisPinReason names why an analysis pins its capture, e.g. "pcap
// analysis: tcp-upstream-loss, syn-retransmitted", or "" when it found
// nothing notable.
func analysisPinReason(a *common.PCAPAnalysis) string {
	var kinds []string
	seen := map[string]bool{}
	for _, f := range a.Notable() {
		if !seen[f.Kind] {
			seen[f.Kind] = true
			kinds = append(kinds, f.Kind)
		}
	}
	if len(kinds) == 0 {
		return ""
	}
	return "pcap analysis: " + strings.Join(kinds, ", ")
}

// contextUntil is a context cancelled when done closes (Ctrl-C during the
// run), so a post-run analysis stops with the run.
func contextUntil(done <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
