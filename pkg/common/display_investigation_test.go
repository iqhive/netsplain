package common

import (
	"io"
	"os"
	"strings"
	"testing"
)

func boolp(b bool) *bool { return &b }

func stallProblem() DetectedProblem {
	return DetectedProblem{
		Address:  "203.0.113.50",
		Mode:     InvestigationModeTFOPath,
		Kind:     FastOpenProblemStall,
		Severity: SeverityCritical,
		Summary:  "TCP Fast Open uploads stalled after the handshake: 1 of 1 TFO streams collapsed to repeated timeouts while plain streams did not",
		Evidence: []string{
			"stream 0 (tcp, request in SYN, early response): 0.5 Mbps, 38% retransmitted, 4 RTOs, cwnd 2/ssthresh 2",
			"1 of 1 TFO streams stalled; no plain (non-TFO) streams ran for comparison",
		},
		FixHint:     "a stateful middlebox likely mishandles TFO connections; workaround: --use-tcp-fast-open=false",
		Investigate: true,
	}
}

// raceReport is a synthetic report with representative formatting cases.
func raceReport() TestResult {
	p := 1e-12
	tfoProbe := func(kept *bool, payload int, quote int) HopProbe {
		hp := HopProbe{Variant: "tfo-syn", Outcome: "icmp", QuoteLen: quote}
		if quote == 8 {
			hp.Quoted = &TCPHeaderInfo{SrcPort: 40000, DstPort: 5201, PayloadLen: -1}
			return hp
		}
		hp.FastOpenOption = kept
		hp.Quoted = &TCPHeaderInfo{SrcPort: 40000, DstPort: 5201, HeaderLen: 52, PayloadLen: payload,
			Options: &TCPOptions{MSS: 1460, WScale: 10, FastOpen: *kept, FastOpenCookieLen: 8}}
		return hp
	}
	return TestResult{
		Type:    TFOInvestigation,
		Address: "203.0.113.50",
		Investigation: &InvestigationReport{
			Mode:      InvestigationModeTFOPath,
			Address:   "203.0.113.50",
			Trigger:   []DetectedProblem{stallProblem()},
			Status:    InvestigationCompleted,
			Severity:  SeverityCritical,
			Mechanism: TFOMechanismEarlyResponseRace,
			Verdict: "A stateful middlebox between this host and hop 1 (192.0.2.1), inclusive, mishandles server data that arrives before the client's handshake ACK: " +
				"it loses the window scale and drops the upload beyond one receive window. 50% [37.7-62.3%] (30/60) of TCP Fast Open uploads with the request in the SYN stall; plain TCP 0% [0.0-11.4%] (0/30).",
			Confidence: "high",
			Location: &PathLocation{AfterHop: 0, UpToHop: 1, UpToAddr: "192.0.2.1",
				Description: "between this host and hop 1 (192.0.2.1), inclusive", Method: "handshake-ACK TTL test"},
			Rates: []RateEstimate{
				NewRateEstimate(TFOArmEarly, "TFO, request in SYN", 30, 60),
				NewRateEstimate(TFOArmPlain, "plain TCP", 0, 30),
				NewRateEstimate(TFOArmSplit, "TFO, 40 B in SYN (split)", 0, 20),
				NewRateEstimate(TFOArmDelayedAck, "TFO, handshake ACK held back", 10, 10),
				NewRateEstimate(TFOArmAckTTL, "TFO, handshake ACK TTL 1", 5, 10),
			},
			PValue:        &p,
			FlowBehaviour: FlowPerConnection,
			Hops: []PathHop{
				{TTL: 1, Addr: "192.0.2.1", RTTMs: 8, Probes: []HopProbe{tfoProbe(boolp(true), 24, 76)}},
				{TTL: 2, Addr: "198.51.100.2", RTTMs: 16, Note: "8-byte quote", Probes: []HopProbe{tfoProbe(nil, 0, 8)}},
				{TTL: 3, Addr: "198.51.100.3", RTTMs: 24, Probes: []HopProbe{tfoProbe(boolp(true), 24, 76)}},
				{TTL: 4, Probes: []HopProbe{{Variant: "tfo-syn", Outcome: "silent"}}},
				{TTL: 5, Addr: "203.0.113.50", RTTMs: 32, Destination: true, Probes: []HopProbe{{Variant: "tfo-syn", Outcome: "synack"}}},
			},
			Techniques: []TechniqueResult{
				{Name: "ab-trials", Tier: TierUnprivileged, Status: TechniqueRan, Summary: "30 of 60 TFO trials failed, 0 of 30 plain"},
				{Name: "ack-ttl-test", Tier: TierUnprivileged, Status: TechniqueRan},
				{Name: "server-evidence", Tier: TierServerAssisted, Status: TechniqueUnavailable, Reason: "older server: predates per-connection diagnostics"},
				{Name: "pcap-race-timing", Tier: TierPrivileged, Status: TechniqueSkipped, Reason: "needs root (CAP_NET_RAW) and libpcap"},
			},
			Findings: []string{
				"Holding back the handshake ACK (TCP_QUICKACK=0) stalled 10 of 10 TFO uploads; putting only 40 request bytes in the SYN stalled 0 of 20: the failure needs the server's data to overtake the handshake ACK.",
			},
			Fixes: []string{
				"Update the firmware/OS of the stateful device between this host and hop 1 (192.0.2.1), inclusive, or relax its TCP window tracking.",
				"Client workaround: run netsplain with --use-tcp-fast-open=false.",
			},
			Trials:         []InvestigationTrial{{Seq: 1, Arm: TFOArmEarly, Port: 5201, Outcome: TrialStalled}},
			ElapsedSeconds: 12,
			TrafficBytes:   8_000_000,
		},
	}
}

func TestFormatInvestigationEmpty(t *testing.T) {
	if s := FormatProblems(nil); s != "" {
		t.Errorf("FormatProblems(nil) = %q", s)
	}
	if s := FormatInvestigationResults(nil); s != "" {
		t.Errorf("FormatInvestigationResults(nil) = %q", s)
	}
	if s := FormatInvestigationResults([]TestResult{{Type: TCPTest}}); s != "" {
		t.Errorf("a result without an investigation rendered %q", s)
	}
	if s := FormatProblemsAndInvestigations(nil, nil); s != "" {
		t.Errorf("FormatProblemsAndInvestigations(nil, nil) = %q", s)
	}
	if out := captureStdout(t, func() { PrintInvestigationResults(nil, nil) }); out != "" {
		t.Errorf("PrintInvestigationResults printed %q", out)
	}
}

func TestFormatProblemsOnly(t *testing.T) {
	hint := DetectedProblem{Address: "203.0.113.50", Mode: InvestigationModeTFOPath, Kind: FastOpenProblemClientDisabled,
		Severity: SeverityWarning, Summary: "this host's kernel does not send TCP Fast Open", FixHint: "sysctl -w net.ipv4.tcp_fastopen=3"}
	out := FormatProblems([]DetectedProblem{stallProblem(), hint})
	for _, want := range []string{
		strings.Repeat("=", 100) + "\n",
		"DETECTED PROBLEMS",
		"[CRITICAL] 203.0.113.50  TCP Fast Open uploads stalled after the handshake",
		"    - stream 0 (tcp, request in SYN, early response): 0.5 Mbps, 38% retransmitted, 4 RTOs, cwnd\n      2/ssthresh 2",
		"    Fix: a stateful middlebox",
		"[WARNING] 203.0.113.50  this host's kernel does not send TCP Fast Open",
		"    Fix: sysctl -w net.ipv4.tcp_fastopen=3",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("problems output misses %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "-> investigating") {
		t.Errorf("FormatProblems cannot know an investigation ran:\n%s", out)
	}
	assertWidth(t, out)

	both := FormatProblemsAndInvestigations([]DetectedProblem{stallProblem(), hint}, []TestResult{raceReport()})
	if strings.Count(both, "-> investigating (tfo-path)") != 1 {
		t.Errorf("want one '-> investigating (tfo-path)' line (the path problem only):\n%s", both)
	}
	if !strings.Contains(both, "INVESTIGATIONS") {
		t.Errorf("combined output misses the investigations section")
	}
}

func TestFormatRaceInvestigation(t *testing.T) {
	out := FormatInvestigationResults([]TestResult{raceReport()})
	for _, want := range []string{
		"INVESTIGATIONS",
		"TCP Fast Open path investigation  203.0.113.50:5201  [completed, 12.0 s, 8.0 MB]",
		"  Triggered by: stall-after-handshake",
		"  Verdict:      A stateful middlebox between this host and hop 1 (192.0.2.1)",
		"  How often:    TFO, request in SYN",
		"50.0%  [37.7-62.3%]   30/60",
		"0.0%  [0.0-11.4%]    0/30     p < 0.001",
		"100.0%  [72.2-100.0%]  10/10",
		"  Where:        between this host and hop 1 (192.0.2.1), inclusive [handshake-ACK TTL test]",
		"  Flows:        per-connection",
		"  Mechanism:    early-response-race",
		"  Confidence:   high",
		"  Path:         TTL  Address",
		"TFO-option  SYN-data",
		"1    192.0.2.1     8.00 ms    kept        24 B",
		"4    *             -          *           *",
		"2    198.51.100.2  16.00 ms   ?           ?          8-byte quote",
		"5    203.0.113.50  32.00 ms   -           -          destination",
		"  Techniques:   ab-trials ........... ran (30 of 60 TFO trials failed, 0 of 30 plain)",
		"server-evidence ..... unavailable (older server: predates per-connection\n",
		"pcap-race-timing .... skipped (needs root (CAP_NET_RAW) and libpcap)",
		"  Findings:     - Holding back the handshake ACK",
		"  Fix:          1. Update the firmware/OS",
		"                2. Client workaround",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("race report misses %q:\n%s", want, out)
		}
	}
	assertWidth(t, out)
}

func TestFormatSkippedAndWrappedInvestigations(t *testing.T) {
	skipped := TestResult{Type: TFOInvestigation, Address: "198.51.100.7", Investigation: &InvestigationReport{
		Mode: InvestigationModeTFOPath, Address: "198.51.100.7", Forced: true, Status: InvestigationSkipped,
		Reason: "TCP Fast Open client support is Linux-only (TCP_FASTOPEN_CONNECT, TCP_INFO); this host runs darwin"}}
	mss := TestResult{Type: MSSClampTest, Address: "198.51.100.7", MSSClampDetected: true, MSSClampHop: 3,
		MSSClampResults: []MSSClampHopResult{{TTL: 3, HopAddress: "192.0.2.1", OriginalMSS: 1460, ReceivedMSS: 1400, Clamped: true}},
		Investigation: &InvestigationReport{Mode: InvestigationModeMSSClamp, Address: "198.51.100.7", Forced: true,
			Status: InvestigationCompleted, Verdict: "The TCP MSS is clamped at hop 3 (192.0.2.1): 1460 sent, 1400 seen there.", ElapsedSeconds: 3.1}}
	failed := TestResult{Type: QoSTest, Investigation: &InvestigationReport{Mode: InvestigationModeDSCPMap, Address: "198.51.100.7",
		Status: InvestigationFailed, Reason: "no burst packets were echoed by the server (512 sent)"}}
	out := FormatInvestigationResults([]TestResult{skipped, mss, failed})
	for _, want := range []string{
		"TCP Fast Open path investigation  198.51.100.7  [skipped]",
		"  Status:       skipped",
		"  Reason:       TCP Fast Open client support is Linux-only",
		"MSS clamp hop walk  198.51.100.7  [completed, 3.1 s]",
		"  Triggered by: forced by --investigate",
		"  Verdict:      The TCP MSS is clamped at hop 3 (192.0.2.1)",
		"DSCP remarking map (all 64 values)  198.51.100.7  [failed]",
		"  Reason:       no burst packets were echoed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output misses %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "How often") || strings.Contains(out, "Techniques:") {
		t.Errorf("skipped/wrapped blocks must stay compact:\n%s", out)
	}

	p := stallProblem()
	p.Address = "198.51.100.7"
	both := FormatProblemsAndInvestigations([]DetectedProblem{p}, []TestResult{skipped})
	if !strings.Contains(both, "-> investigation skipped (tfo-path): TCP Fast Open client support is Linux-only") {
		t.Errorf("skipped investigation not announced:\n%s", both)
	}

	printed := captureStdout(t, func() { PrintInvestigationResults(nil, []TestResult{mss}) })
	if !strings.Contains(printed, "MSS clamp hop walk") || !strings.Contains(printed, "MSS CLAMP DETECTION RESULTS") {
		t.Errorf("printed output:\n%s", printed)
	}
}

func TestFormatFlowSticky(t *testing.T) {
	r := raceReport()
	est := NewRateEstimate("flows", "", 2, 4)
	r.Investigation.FlowBehaviour, r.Investigation.FlowsAffected = FlowSticky, &est
	r.Investigation.Location = nil
	out := FormatInvestigationResults([]TestResult{r})
	if !strings.Contains(out, "Flows:        flow-sticky (50% [15-85%] of flows, 2 of 4 source ports)") {
		t.Errorf("flow-sticky row:\n%s", out)
	}
	if !strings.Contains(out, "Where:        not determined: server-evidence: older server") {
		t.Errorf("where row without a location:\n%s", out)
	}
}

// assertWidth checks no rendered line exceeds the 100-column report.
func assertWidth(t *testing.T, out string) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if len(l) > reportWidth {
			t.Errorf("line longer than %d columns (%d): %q", reportWidth, len(l), l)
		}
	}
}

func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	f()
	os.Stdout = old
	_ = w.Close()
	return <-done
}
