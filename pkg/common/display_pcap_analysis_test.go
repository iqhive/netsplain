package common

import (
	"strings"
	"testing"
	"time"
)

func pcapAnalysisFixture() PCAPAnalysis {
	first := time.Date(2025, 1, 1, 7, 0, 0, 0, time.Local)
	return PCAPAnalysis{
		Label:       "IPv4 client capture",
		Address:     "203.0.113.50",
		Source:      "/tmp/netsplain_client_ipv4_20250101T070000Z-1_*.pcap",
		Packets:     48211,
		FirstPacket: first,
		LastPacket:  first.Add(95 * time.Second),
		HeadersOnly: true,
		Findings: []PCAPFinding{
			{Analyzer: "sample-counts", Kind: "count-above-limit", Severity: SeverityCritical,
				Summary:  "packet count exceeded the sample limit on one flow in this capture even though the other five flows stayed below the limit throughout the measurement",
				Evidence: []string{"120 packets counted on the busiest flow", "sample limit was 100 packets per flow"},
				FixHint:  "compare with the server's capture (--analyze-pcap-peer) to verify the packet count"},
			{Analyzer: "sample-counts", Kind: "count-near-limit", Severity: SeverityWarning, Summary: "another flow reached 98 packets"},
			{Analyzer: "sample-timing", Kind: "timing-unavailable", Severity: SeverityInfo, Summary: "no timing samples for the first flow"},
			{Analyzer: "sample-timing", Kind: "timing-window", Severity: SeverityInfo, Summary: "the timing window covered ten seconds"},
		},
		Analyzers: []PCAPAnalyzerReport{{Name: "sample-counts", Summary: "6 flows counted"}, {Name: "sample-timing"}},
		Notes:     []string{"One capture point: loss and changes are placed before or after this host, not on a hop."},
	}
}

func TestFormatPCAPAnalysisNothingNotable(t *testing.T) {
	quiet := PCAPAnalysis{Label: "IPv4 client capture", Packets: 10,
		Findings: []PCAPFinding{{Kind: "timing-unavailable", Severity: SeverityInfo, Summary: "no timing samples"}}}
	if got := FormatPCAPAnalysis([]PCAPAnalysis{quiet, {Label: "IPv6 client capture"}}, false); got != "" {
		t.Fatalf("no notable finding must render nothing after a run, got:\n%s", got)
	}
	if got := FormatPCAPAnalysis(nil, true); got != "" {
		t.Fatalf("no analysis must render nothing, got:\n%s", got)
	}
}

// After a run only warning and critical findings are shown, most severe
// first, each with its evidence and fix; a line says how many info
// findings were left for the JSON.
func TestFormatPCAPAnalysisNotable(t *testing.T) {
	a := pcapAnalysisFixture()
	got := FormatPCAPAnalysis([]PCAPAnalysis{a}, false)
	if !strings.HasPrefix(got, reportBanner("PCAP ANALYSIS")) {
		t.Fatalf("missing banner:\n%s", got)
	}
	for _, want := range []string{
		"IPv4 client capture (203.0.113.50): 48211 packets, 07:00:00-07:01:35 (local time), headers only\n",
		"[CRITICAL] packet count exceeded the sample limit",
		"    - 120 packets counted",
		"    Fix: compare with the server's capture",
		"[WARNING]  another flow reached 98 packets\n",
		"  (2 info findings and per-flow detail in the JSON: pcap_analysis)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "no timing samples") || strings.Contains(got, "Analyzers:") || strings.Contains(got, "Notes:") {
		t.Errorf("post-run section shows info findings, analyzers or notes:\n%s", got)
	}
	if strings.Index(got, "[CRITICAL]") > strings.Index(got, "[WARNING]") {
		t.Errorf("critical finding must come first:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if len(line) > reportWidth {
			t.Errorf("line longer than %d characters: %q", reportWidth, line)
		}
	}

	if !strings.Contains(got, "\n    ") || strings.Count(got, "packet count exceeded") != 1 {
		t.Errorf("long summary not wrapped:\n%s", got)
	}
}

// The offline mode shows everything: info findings, each analyzer's
// summary (a placeholder when it had none), the notes and the source.
func TestFormatPCAPAnalysisAll(t *testing.T) {
	a := pcapAnalysisFixture()
	a.Incomplete = true
	a.PeerSource = "/tmp/server.index.json"
	empty := PCAPAnalysis{Label: "peer capture", Packets: 0}
	got := FormatPCAPAnalysis([]PCAPAnalysis{a, empty}, true)
	for _, want := range []string{
		"incomplete\n",
		"  Source: /tmp/netsplain_client_ipv4_",
		"  Compared with: /tmp/server.index.json\n",
		"[INFO]     no timing samples for the first flow\n",
		"\n  Analyzers:\n    sample-counts: 6 flows counted\n    sample-timing: nothing to report\n",
		"\n  Notes:\n    - One capture point:",
		"peer capture: 0 packets\n  No findings.\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "info findings and per-flow detail") {
		t.Errorf("offline mode must not point to the JSON for info findings:\n%s", got)
	}
}

func TestPCAPAnalysisNotableAndRank(t *testing.T) {
	a := pcapAnalysisFixture()
	n := a.Notable()
	if len(n) != 2 || n[0].Kind != "count-above-limit" || n[1].Kind != "count-near-limit" {
		t.Fatalf("Notable = %+v", n)
	}
	if (*PCAPAnalysis)(nil).Notable() != nil {
		t.Fatal("nil analysis has notable findings")
	}
	for s, want := range map[Severity]int{SeverityCritical: 3, SeverityWarning: 2, SeverityInfo: 1, "": 0, "bogus": 0} {
		if got := s.Rank(); got != want {
			t.Errorf("%q.Rank() = %d, want %d", s, got, want)
		}
	}
}
