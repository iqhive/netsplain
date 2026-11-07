package common

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// captureStdoutOf runs fn and returns everything it wrote to os.Stdout.
func captureStdoutOf(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	stdout := os.Stdout
	rw, ww, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	read := make(chan error, 1)
	go func() {
		_, err := buf.ReadFrom(rw)
		read <- err
	}()
	os.Stdout = ww
	fn()
	os.Stdout = stdout
	if err := ww.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	if err := <-read; err != nil {
		t.Fatalf("read stdout pipe: %v", err)
	}
	return buf.String()
}

// GroupResultsByType must include TCP Fast Open and TLS Fast Open results
// in the TCP tables.
func TestGroupResultsByTypeKeepsFastOpenResults(t *testing.T) {
	results := []TestResult{
		{Type: TCPTest, Size: LargeTest, MeanThroughput: 1},
		{Type: TCPFastOpenTest, Size: LargeTest, MeanThroughput: 2},
		{Type: TLSFastOpenTest, Size: LargeTest, MeanThroughput: 3},
		{Type: BufferbloatTest, BaselineLatencyMs: 4},
		{Type: MTUTest, MTU: 1500},
	}
	g := GroupResultsByType(results)
	if len(g.TCPResults) != 1 || len(g.TCPFastOpenResults) != 1 || len(g.TLSFastOpenResults) != 1 {
		t.Fatalf("grouping = tcp:%d tfo:%d tlsfo:%d, want 1/1/1", len(g.TCPResults), len(g.TCPFastOpenResults), len(g.TLSFastOpenResults))
	}

	out := captureStdoutOf(t, func() { PrintGroupedResults(g) })
	for _, want := range []string{"TCP TEST RESULTS", "TCP FAST OPEN TEST RESULTS", "TLS FAST OPEN TEST RESULTS", "BUFFERBLOAT TEST RESULTS", "MTU DISCOVERY RESULTS"} {
		if !strings.Contains(out, want) {
			t.Errorf("standard display missing %q section", want)
		}
	}

	enhanced := captureStdoutOf(t, func() { PrintEnhancedResults(g) })
	for _, want := range []string{"ENHANCED TCP TEST RESULTS", "ENHANCED TCP FAST OPEN TEST RESULTS", "ENHANCED TLS FAST OPEN TEST RESULTS", "BUFFERBLOAT TEST RESULTS", "MTU DISCOVERY RESULTS"} {
		if !strings.Contains(enhanced, want) {
			t.Errorf("enhanced display missing %q section", want)
		}
	}
}

// Stable throughput must converge with real ticker timestamps, including
// partial credit for an interval overlapping the window boundary.
func TestHasConvergedWithJitteredTimestamps(t *testing.T) {
	base := time.Now()
	var ints []IntervalMetric
	ts := base
	for i := 0; i < 8; i++ {
		ts = ts.Add(time.Second + time.Duration(300+i*100)*time.Microsecond)
		ints = append(ints, IntervalMetric{Timestamp: ts, Throughput: 100})
	}
	if !HasConverged(ints, 3, 5, 0.01, 1) {
		t.Fatal("stable throughput with jittered 1s gaps must converge")
	}

	ramp := make([]IntervalMetric, len(ints))
	copy(ramp, ints)
	for i := len(ramp) - 3; i < len(ramp); i++ {
		ramp[i].Throughput = 120
	}
	if HasConverged(ramp, 3, 5, 0.01, 1) {
		t.Fatal("a 20% rise in the recent window must not count as converged")
	}
}

func TestWindowAveragesPartialCredit(t *testing.T) {
	base := time.Now()
	ints := []IntervalMetric{
		{Timestamp: base.Add(2 * time.Second), Throughput: 10},
		{Timestamp: base.Add(4 * time.Second), Throughput: 20},
		{Timestamp: base.Add(6 * time.Second), Throughput: 30},
	}
	_, baselineAvg, _, baselineDur := windowAverages(ints, ints[2].Timestamp, 3, 5, 2)
	if baselineDur < 4.999 || baselineDur > 5.001 {
		t.Fatalf("baselineDur = %v, want 5 (partial credit for the boundary interval)", baselineDur)
	}

	if baselineAvg < 21.99 || baselineAvg > 22.01 {
		t.Fatalf("baselineAvg = %v, want 22", baselineAvg)
	}
}

// Ordering analysis must be bounded by observed packets, independent of untrusted sequence values.
func TestAnalyzeOrderingBoundedByPacketCount(t *testing.T) {
	packets := []PacketInfo{
		{ID: 1, DSCP: 0, BurstIndex: 0, SendSeq: 0, RecvSeq: 0},
		{ID: 2, DSCP: 46, BurstIndex: 0, SendSeq: 0x7FFFFFFF, RecvSeq: 1},
	}
	done := make(chan OrderingSummary, 1)
	go func() { done <- AnalyzeOrdering(packets) }()
	select {
	case s := <-done:
		if s.Total != 2 {
			t.Fatalf("Total = %d, want 2", s.Total)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AnalyzeOrdering did not finish: work is not bounded by packet count")
	}
}

// AnalyzeOrdering classifies a packet as priority-scheduled only when it
// actually overtook a lower-priority packet (sent before it, received after
// it). Overtaking a higher-priority packet is misordering.
func TestAnalyzeOrderingOvertakenPackets(t *testing.T) {
	cases := []struct {
		name     string
		packets  []PacketInfo
		priority int
		misorder int
	}{
		{
			name: "EF overtakes best effort: one priority event, no misorder",
			packets: []PacketInfo{
				{DSCP: 0, SendSeq: 0, RecvSeq: 1},
				{DSCP: 46, SendSeq: 1, RecvSeq: 0},
			},
			priority: 1, misorder: 0,
		},
		{
			name: "best effort overtakes EF",
			packets: []PacketInfo{
				{DSCP: 46, SendSeq: 0, RecvSeq: 1},
				{DSCP: 0, SendSeq: 1, RecvSeq: 0},
			},
			priority: 0, misorder: 1,
		},
		{
			name: "CS6 displaced by EF (higher rank)",
			packets: []PacketInfo{
				{DSCP: 48, SendSeq: 0, RecvSeq: 1},
				{DSCP: 46, SendSeq: 1, RecvSeq: 0},
			},
			priority: 1, misorder: 0,
		},
		{
			name: "equal priority overtaking is misordering",
			packets: []PacketInfo{
				{DSCP: 46, SendSeq: 0, RecvSeq: 1},
				{DSCP: 46, SendSeq: 1, RecvSeq: 0},
			},
			priority: 0, misorder: 1,
		},
		{
			name: "a lost packet does not make later arrivals out of order",
			packets: []PacketInfo{
				{DSCP: 0, SendSeq: 0, RecvSeq: 0},

				{DSCP: 8, SendSeq: 2, RecvSeq: 1},
				{DSCP: 16, SendSeq: 3, RecvSeq: 2},
			},
			priority: 0, misorder: 0,
		},
		{
			name: "displaced by both higher and lower priority is misordered",
			packets: []PacketInfo{
				{DSCP: 8, SendSeq: 0, RecvSeq: 2},
				{DSCP: 46, SendSeq: 1, RecvSeq: 0},
				{DSCP: 0, SendSeq: 2, RecvSeq: 1},
			},
			priority: 0, misorder: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := AnalyzeOrdering(tc.packets)
			if s.PriorityScheduled != tc.priority || s.Misordered != tc.misorder {
				t.Fatalf("got priority=%d misordered=%d, want %d/%d (%+v)", s.PriorityScheduled, s.Misordered, tc.priority, tc.misorder, s)
			}
		})
	}
}

type fakeRequestConfig struct{}

func (fakeRequestConfig) RequestMonitoringInterval() int      { return 3 }
func (fakeRequestConfig) RequestTestMode() string             { return "timed" }
func (fakeRequestConfig) RequestAutoShortTermSeconds() int    { return 7 }
func (fakeRequestConfig) RequestAutoLongTermSeconds() int     { return 9 }
func (fakeRequestConfig) RequestPCAPFilter() string           { return "udp port 5201" }
func (fakeRequestConfig) RequestPCAPBufferSize() int          { return 123 }
func (fakeRequestConfig) RequestPCAPMaxSize() int64           { return 456 }
func (fakeRequestConfig) RequestMinAutoRunSeconds() int       { return 0 }
func (fakeRequestConfig) RequestMaxTimeToPlateauSeconds() int { return 0 }
func (fakeRequestConfig) RequestRunAfterPlateauSeconds() int  { return 0 }
func (fakeRequestConfig) RequestImpair() string               { return "" }
func (fakeRequestConfig) RequestOneWay() bool                 { return false }

// ConfigToTestRequest must read the configured values through adapter
// methods for func-typed config fields.
func TestConfigToTestRequestMapsRequestConfig(t *testing.T) {
	tr := ConfigToTestRequest("h", 1, 2, 3, 4, 53, "8.8.8.8", false, false, false, false, false, fakeRequestConfig{})
	if tr.MonitoringInterval != 3 || tr.TestMode != "timed" || tr.AutoShortTermSeconds != 7 || tr.AutoLongTermSeconds != 9 {
		t.Fatalf("auto/monitoring settings not mapped: %+v", tr)
	}
	if tr.PCAPFilter != "udp port 5201" || tr.PCAPBufferSize != 123 || tr.PCAPMaxSize != 456 {
		t.Fatalf("pcap settings not mapped: %+v", tr)
	}
}

type zeroIntervalConfig struct{}

func (zeroIntervalConfig) MonitoringInterval() int { return 0 }

func TestConfigToTestRequestKeepsDefaultForZeroInterval(t *testing.T) {
	tr := ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, zeroIntervalConfig{})
	if tr.MonitoringInterval != 1 {
		t.Fatalf("MonitoringInterval = %d, want default 1 for a zero config value", tr.MonitoringInterval)
	}
}

// --use-tls must survive WithTCPParams; params only ever add TLS.
func TestWithTCPParamsPreservesClientTLS(t *testing.T) {
	tr := ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, true, false, false, false, nil).WithTCPParams(TCPTestParams{Size: LargeTest})
	if !tr.UseTLS {
		t.Fatal("WithTCPParams dropped the client-level UseTLS setting")
	}
	tr2 := ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, nil).WithTCPParams(TCPTestParams{Size: LargeTest, UseTLS: true})
	if !tr2.UseTLS {
		t.Fatal("WithTCPParams must enable TLS when the params ask for it")
	}
}

func TestTestRequestAutoWindowJSONTags(t *testing.T) {
	b, err := json.Marshal(TestRequest{AutoShortTermSeconds: 3, AutoLongTermSeconds: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"auto_short_term_seconds":3`, `"auto_long_term_seconds":5`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON %s missing %s", b, want)
		}
	}
	if strings.Contains(string(b), "_seconds_seconds") {
		t.Errorf("JSON tag still carries the duplicated suffix: %s", b)
	}
}

func TestMultiTestResultsErrorsSerialiseMessages(t *testing.T) {
	m := MultiTestResults{Errors: map[TestType]string{TCPTest: "connection refused"}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"tcp":"connection refused"`) {
		t.Fatalf("error message lost in JSON: %s", b)
	}
}

// The per-DSCP table must not render the "burst" aggregate container
// as if it were a DSCP class.
func TestEnhancedQoSLegacyTableSkipsBurstContainer(t *testing.T) {
	r := TestResult{Type: QoSTest, DSCPSent: -1, DSCPReceived: -1, QoSResults: map[string]interface{}{
		"dscp_46": dscpRow(46, 10, 0, 1, 0.1, false),
		"burst":   map[string]interface{}{"packets_sent": 8, "all_matched": true},
	}}
	out := captureStdoutOf(t, func() { printEnhancedQoSResults([]TestResult{r}) })
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "│") && strings.Contains(strings.ToLower(line), "burst") && !strings.Contains(line, "Burst") {
			t.Fatalf("burst container rendered as a DSCP row: %q", line)
		}
	}
	if !strings.Contains(out, "46") {
		t.Fatalf("dscp_46 row missing from output:\n%s", out)
	}
}

// The enhanced QoS view must report a failed burst instead of rendering the
// zero values as "DSCP 0 / Unchanged".
func TestEnhancedQoSShowsBurstError(t *testing.T) {
	r := TestResult{Type: QoSTest, QoSResults: map[string]interface{}{"burst_error": "no burst packets were echoed"}}
	out := captureStdoutOf(t, func() { printEnhancedQoSResults([]TestResult{r}) })
	if !strings.Contains(out, "no burst packets were echoed") || !strings.Contains(out, "Burst failed") {
		t.Fatalf("burst error not surfaced:\n%s", out)
	}
	if strings.Contains(out, "Unchanged") {
		t.Fatalf("failed burst rendered as an unchanged DSCP result:\n%s", out)
	}
}
