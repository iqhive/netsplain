package common

import (
	"strings"
	"testing"
)

// mpquicFixture contains round synthetic counters and rates for two paths.
// Each leg reports the pinned transport's per-path NewReno controllers.
func mpquicFixture() TestResult {
	lib := func(side CongestionSide) *CongestionControl {
		return &CongestionControl{Algorithm: "newreno", Side: side, Source: CCSourceLibrary, Detail: "mp-quic-go v0.3.1, one uncoupled controller per path"}
	}
	pid := uint32(1)
	return TestResult{
		Type: MPQUICTest, Direction: DirectionUpload, Size: LargeTest, RequestSize: 10485760, Duration: 1,
		MinThroughput: 14, MeanThroughput: 15, MaxThroughput: 16, MeanLatency: 20,
		CongestionControl: lib(CCSideClient),
		MPQUIC: &MPQUICInfo{
			Negotiated: true, Scheduler: MPQUICSchedulerRoundRobin, MaxPaths: 4,
			LocalAddrs: []string{"127.0.0.1", "127.0.0.2"},
			Paths: []MPQUICPath{
				{ID: 0, Local: "127.0.0.1:40000", Remote: "127.0.0.1:5203", Mbps: 8.0, SharePct: 50.0, PacketsSent: 1000, BytesSent: 1000000, PacketsReceived: 1000, BytesReceived: 1000000, PeerMatched: true, DeclaredLost: 3, SRTTMs: 20, UpMs: 100},
				{ID: 1, Local: "127.0.0.2:40000", Remote: "127.0.0.1:5203", Mbps: 8.0, SharePct: 50.0, PacketsSent: 1000, BytesSent: 1000000, PacketsReceived: 999, BytesReceived: 999000, PeerMatched: true, RealLost: 1, SRTTMs: 40, UpMs: 200},
			},
			ServerFlows: []MPQUICFlow{{Local: "127.0.0.1:5203", Remote: "127.0.0.2:40000", RxPackets: 999, RxBytes: 999000, PathID: &pid}},
		},
		Download: &TestResult{
			Type: MPQUICTest, Direction: DirectionDownload, Size: LargeTest, RequestSize: 262128, Duration: 1,
			MinThroughput: 14, MeanThroughput: 15, MaxThroughput: 16,
			CongestionControl: lib(CCSideServer),
			MPQUIC: &MPQUICInfo{
				Negotiated: true, Scheduler: MPQUICSchedulerRoundRobin, MaxPaths: 4,
				LocalAddrs: []string{"127.0.0.1", "127.0.0.2"},
				Paths: []MPQUICPath{
					{ID: 0, Local: "127.0.0.1:40000", Remote: "127.0.0.1:5203", Mbps: 8.0, SharePct: 50.0, PacketsSent: 1000, PacketsReceived: 1000, BytesReceived: 1000000, PeerMatched: true},
					{ID: 1, Local: "127.0.0.2:40000", Remote: "127.0.0.1:5203", Mbps: 8.0, SharePct: 50.0, PacketsSent: 1000, PacketsReceived: 1000, BytesReceived: 1000000, PeerMatched: true},
				},
			},
		},
	}
}

// The MP-QUIC test renders as its own table with the QUIC rows, the
// congestion row and a Paths row, then the per-path table and the notes.
func TestDisplayMPQUICResults(t *testing.T) {
	out := captureStdoutOf(t, func() { PrintGroupedResults(GroupResultsByType([]TestResult{mpquicFixture()})) })
	for _, want := range []string{
		"MP-QUIC TEST RESULTS",
		"Large Up (10485760B)", "Large Down (262128B)",
		"newreno (client)", "newreno (server)",
		"  MP-QUIC: newreno, fixed by mp-quic-go v0.3.1, one uncoupled controller per path",
		"MP-QUIC PATHS",
		"127.0.0.2:40000 → 127.0.0.1:5203",
		"MP-QUIC: round-robin scheduler, multipath negotiated, max 4 paths; local addresses 127.0.0.1, 127.0.0.2",
		"Per-path rates count UDP payload bytes",
		directionsFooter,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "QUIC TEST RESULTS") && !strings.Contains(out, "MP-QUIC TEST RESULTS") {
		t.Errorf("rendered under the QUIC title:\n%s", out)
	}
	rows := tableRowLines(out)
	if i := rowIndex(rows, "Paths"); i < 0 || strings.Count(rows[i], "2/2") != 2 {
		t.Errorf("Paths row must read 2/2 on both legs:\n%s", out)
	}
	if i, j := rowIndex(rows, "Max Jitter (ms)"), rowIndex(rows, congestionRowMetric); j != i+1 {
		t.Errorf("Congestion Control row must follow Max Jitter:\n%s", out)
	}
	// Four path rows: two paths per leg, upload first.
	var upRows, downRows int
	for _, r := range rows {
		switch {
		case strings.HasPrefix(r, "│ Large Up ") && strings.Contains(r, "→"):
			upRows++
		case strings.HasPrefix(r, "│ Large Down ") && strings.Contains(r, "→"):
			downRows++
		}
	}
	if upRows != 2 || downRows != 2 {
		t.Errorf("path rows: %d up, %d down, want 2 and 2:\n%s", upRows, downRows, out)
	}
	if strings.Contains(out, "RTT differences") {
		t.Errorf("no skew in the fixture, but the note printed:\n%s", out)
	}
}

// A path the server's counters could not be matched to (NAT) shows "-"
// for the far end's figures and for real loss, never a fabricated 0.
func TestMPQUICPathRowsUnmatched(t *testing.T) {
	r := mpquicFixture()
	r.MPQUIC.Paths[1].PeerMatched = false
	r.MPQUIC.Paths[1].PacketsReceived = 0
	r.Download.MPQUIC.Paths[1].PeerMatched = false
	_, cols, anyDown := directionColumns(map[TestSize]TestResult{LargeTest: r})
	rows := mpquicPathRows(cols, anyDown, false)
	if len(rows) != 4 {
		t.Fatalf("rows: %d", len(rows))
	}

	up := rows[1].Data
	if up[5] != "-" || up[7] != "-" || up[4] == "-" || up[8] == "-" {
		t.Errorf("unmatched upload path: recv and real loss must be '-', sent and SRTT kept: %v", up)
	}
	down := rows[3].Data
	if down[4] != "-" || down[6] != "-" || down[7] != "-" || down[8] != "-" || down[5] == "-" {
		t.Errorf("unmatched download path: the server's sent, declared loss, SRTT and real loss must be '-': %v", down)
	}
	if matched := rows[0].Data; matched[7] != "0" {
		t.Errorf("matched path real loss: %v", matched)
	}
}

// A run that could not negotiate multipath reads "1 (single-path)" with
// its note once (not once per leg); a path that carried nothing is counted
// out of the Paths cell; the RTT-skew signature adds its explanation.
func TestMPQUICDegradedNotes(t *testing.T) {
	single := mpquicFixture()
	for _, info := range []*MPQUICInfo{single.MPQUIC, single.Download.MPQUIC} {
		info.Negotiated = false
		info.Note = "server did not negotiate multipath: ran single-path"
		info.Paths = info.Paths[:1]
	}
	out := captureStdoutOf(t, func() { DisplayMPQUICResults([]TestResult{single}) })
	if !strings.Contains(out, "1 (single-path)") || strings.Count(out, "MP-QUIC note: server did not negotiate multipath: ran single-path") != 1 {
		t.Errorf("single-path rendering:\n%s", out)
	}
	if !strings.Contains(out, "multipath not negotiated") {
		t.Errorf("settings line must say not negotiated:\n%s", out)
	}

	idle := mpquicFixture()
	idle.MPQUIC.Paths[1].BytesSent, idle.MPQUIC.Paths[1].Mbps, idle.MPQUIC.Paths[1].SharePct = 0, 0, 0
	idle.MPQUIC.Note = "path 127.0.0.2:40000 carried no traffic"
	_, cols, _ := directionColumns(map[TestSize]TestResult{LargeTest: idle})
	if got := mpquicPathsCell(cols[0]); got != "1/2" {
		t.Errorf("Paths cell with an idle path: %q", got)
	}
	if got := mpquicPathsCell(cols[1]); got != "2/2" {
		t.Errorf("download Paths cell: %q", got)
	}

	skew := mpquicFixture()
	skew.MPQUIC.Paths[1].DeclaredLost = 635
	skew.MPQUIC.Paths[1].RealLost = 1
	out = captureStdoutOf(t, func() { DisplayMPQUICResults([]TestResult{skew}) })
	if !strings.Contains(out, "Declared losses far above real loss are packets the sender's QUIC stack declared lost although they arrived (spurious loss detection on the path), not network loss") {
		t.Errorf("RTT-skew note missing:\n%s", out)
	}

	skew.MPQUIC.Paths[1].PeerMatched = false
	if mpquicRTTSkew(skew.MPQUIC.Paths[1]) {
		t.Error("an unmatched path must not be flagged")
	}
	if !mpquicRTTSkew(MPQUICPath{PeerMatched: true, DeclaredLost: 20}) || mpquicRTTSkew(MPQUICPath{PeerMatched: true, DeclaredLost: 19}) ||
		mpquicRTTSkew(MPQUICPath{PeerMatched: true, DeclaredLost: 100, RealLost: 10}) {
		t.Error("skew thresholds: >= 20 declared and > 10x max(real, 1)")
	}
}

// A one-way MP-QUIC run labels its path rows "Large Up" although the main
// table's header has no direction.
func TestMPQUICOneWay(t *testing.T) {
	r := mpquicFixture()
	r.Download = nil
	out := captureStdoutOf(t, func() { DisplayMPQUICResults([]TestResult{r}) })
	if !strings.Contains(out, "Large (10485760B)") || !strings.Contains(out, "│ Large Up ") {
		t.Errorf("one-way rendering:\n%s", out)
	}
	if strings.Contains(out, directionsFooter) {
		t.Errorf("one-way output must not carry the directions footer:\n%s", out)
	}
}

// The enhanced view adds the per-path details and the server's flows.
func TestEnhancedMPQUICResults(t *testing.T) {
	out := captureStdoutOf(t, func() { PrintEnhancedResults(GroupResultsByType([]TestResult{mpquicFixture()})) })
	for _, want := range []string{"ENHANCED MP-QUIC TEST RESULTS", "MP-QUIC TEST RESULTS", "MP-QUIC PATH DETAILS", "MP-QUIC SERVER FLOWS", "127.0.0.1:5203 → 127.0.0.2:40000", "200.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// withWindows supplies synthetic sender windows for both leg directions.
func withWindows(r TestResult) TestResult {
	r.MPQUIC.Paths[0].CwndBytes, r.MPQUIC.Paths[0].PeakCwndBytes = 65536, 1048576
	r.MPQUIC.Paths[0].BytesInFlight, r.MPQUIC.Paths[0].PeakBytesInFlight = 0, 1048576
	r.Download.MPQUIC.Paths[1].CwndBytes, r.Download.MPQUIC.Paths[1].PeakCwndBytes = 2048, 4096
	r.Download.MPQUIC.Paths[1].BytesInFlight, r.Download.MPQUIC.Paths[1].PeakBytesInFlight = 1024, 3072
	return r
}

// Window columns appear when a path reports a window. Each cell shows
// end / peak, zero in flight reads "0 B", and absent windows read "-".
// A table without window data omits those columns.
func TestMPQUICWindowColumns(t *testing.T) {
	_, cols, _ := directionColumns(map[TestSize]TestResult{LargeTest: mpquicFixture()})
	if mpquicHasWindow(cols) || len(mpquicPathHeadersFor(false)) != 10 {
		t.Fatal("the fixture has no windows: no extra columns")
	}
	out := captureStdoutOf(t, func() { DisplayMPQUICResults([]TestResult{mpquicFixture()}) })
	if strings.Contains(out, "Cwnd") {
		t.Errorf("window columns or note without data:\n%s", out)
	}

	r := withWindows(mpquicFixture())
	_, cols, anyDown := directionColumns(map[TestSize]TestResult{LargeTest: r})
	if !mpquicHasWindow(cols) {
		t.Fatal("windows not detected")
	}
	headers := mpquicPathHeadersFor(true)
	if len(headers) != 12 || headers[10] != "Cwnd End/Peak" || headers[11] != "In Flight End/Peak" {
		t.Fatalf("headers %v", headers)
	}
	if len(mpquicPathHeaders) != 10 {
		t.Fatal("mpquicPathHeadersFor must not grow the shared header slice")
	}
	rows := mpquicPathRows(cols, anyDown, true)
	if len(rows) != 4 {
		t.Fatalf("rows: %d", len(rows))
	}
	if got := rows[0].Data[9:]; got[0] != "64.00 KB / 1.00 MB" || got[1] != "0 B / 1.00 MB" {
		t.Errorf("upload path 0 window cells %v", got)
	}
	if got := rows[1].Data[9:]; got[0] != "-" || got[1] != "-" {
		t.Errorf("a path without a window reads '-': %v", got)
	}
	if got := rows[3].Data[9:]; got[0] != "2.00 KB / 4.00 KB" || got[1] != "1.00 KB / 3.00 KB" {
		t.Errorf("download path 1 window cells %v", got)
	}

	out = captureStdoutOf(t, func() { DisplayMPQUICResults([]TestResult{r}) })
	for _, want := range []string{"Cwnd End/Peak", "64.00 KB / 1.00 MB", "Cwnd and In Flight are the leg sender's congestion window"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}

	r.MPQUIC.ServerFlows[0].CwndBytes, r.MPQUIC.ServerFlows[0].PeakCwndBytes = 28672, 40960
	_, cols, _ = directionColumns(map[TestSize]TestResult{LargeTest: r})
	if mpquicServerFlowsHaveWindow(cols) {
		t.Fatal("an upload server flow's window counted as the sender's")
	}

	r.Download.MPQUIC.ServerFlows = []MPQUICFlow{{Local: "127.0.0.1:5203", Remote: "127.0.0.2:40000", TxPackets: 1000, TxBytes: 1000000, CwndBytes: 4096, PeakCwndBytes: 8192}}
	_, cols, anyDown = directionColumns(map[TestSize]TestResult{LargeTest: r})
	if !mpquicServerFlowsHaveWindow(cols) {
		t.Fatal("download server flow window not detected")
	}
	rows = mpquicServerFlowRows(cols, anyDown, true)
	if len(rows) != 2 {
		t.Fatalf("server flow rows: %d", len(rows))
	}
	if got := rows[0].Data[8:]; got[0] != "-" || got[1] != "-" {
		t.Errorf("upload server flow window cells %v, want '-'", got)
	}
	if got := rows[1].Data[8:]; got[0] != "4.00 KB / 8.00 KB" || got[1] != "0 B / 0 B" {
		t.Errorf("download server flow window cells %v", got)
	}
	if got := mpquicServerFlowRows(cols, anyDown, false)[0].Data; len(got) != 8 {
		t.Errorf("server flow row without windows: %v", got)
	}
}

// The interactive UI's per-path lines: one heading per leg, one line per
// path with the far end's figures when matched, the window when reported,
// then the console notes.
func TestMPQUICPathLines(t *testing.T) {
	r := withWindows(mpquicFixture())
	r.Download.MPQUIC.Paths[0].PeerMatched = false
	lines := MPQUICPathLines([]TestResult{r})
	text := strings.Join(lines, "\n")
	for _, want := range []string{
		"Large Up: paths 2/2",
		"  path 0 127.0.0.1:40000 → 127.0.0.1:5203: 8.0 Mbps (50.0%), lost declared 3, real 0, SRTT 20.0 ms, cwnd 64.00 KB / 1.00 MB, in flight 0 B / 1.00 MB",
		"Large Down: paths 2/2",
		"  path 0 127.0.0.1:40000 → 127.0.0.1:5203: 8.0 Mbps (50.0%), server counters not matched (NAT?)",
		"cwnd 2.00 KB / 4.00 KB, in flight 1.00 KB / 3.00 KB",
		"MP-QUIC: round-robin scheduler, multipath negotiated, max 4 paths",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
	one := mpquicFixture()
	one.Download = nil
	if l := MPQUICPathLines([]TestResult{one}); len(l) == 0 || !strings.HasPrefix(l[0], "Large Up: paths") {
		t.Errorf("one-way lines %v", l)
	}
	if MPQUICPathLines([]TestResult{{Type: QUICTest}}) != nil {
		t.Error("no MP-QUIC result, no lines")
	}
}
