package common

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// bidirTCPWithCC is a bidirectional Large TCP result whose legs carry the
// given congestion-control values (nil for none).
func bidirTCPWithCC(typ TestType, up, down *CongestionControl) TestResult {
	return TestResult{
		Type: typ, Direction: DirectionUpload, Size: LargeTest, RequestSize: 10485760, Parallel: 1,
		Duration: 10, BytesSent: 1157627904, MinThroughput: 941.2, MeanThroughput: 943, MaxThroughput: 945.7,
		TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true, CongestionControl: up,
		Download: &TestResult{
			Type: typ, Direction: DirectionDownload, Size: LargeTest, RequestSize: 262128,
			Duration: 10, BytesReceived: 1100000000, MinThroughput: 900, MeanThroughput: 910, MaxThroughput: 920,
			TCPSendBufferKB: 4096, TCPSendBufferIsOSDefault: true, CongestionControl: down,
		},
	}
}

// tableRowLines returns the output lines that start a table row ("│ ").
func tableRowLines(out string) []string {
	var rows []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "│ ") {
			rows = append(rows, l)
		}
	}
	return rows
}

// rowIndex is the position of the first row whose metric starts with
// metric, or -1.
func rowIndex(rows []string, metric string) int {
	for i, r := range rows {
		if strings.HasPrefix(r, "│ "+metric) {
			return i
		}
	}
	return -1
}

// The TCP-family tables (TCP, TCP Fast Open, TLS Fast Open) show a
// "Congestion Control" row right after "TCP Send Buffer", one cell per
// leg's sender, and the footnote that says whose sender each column is.
func TestTCPTablesShowCongestionRow(t *testing.T) {
	up := &CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket}
	down := &CongestionControl{Algorithm: "bbr", Side: CCSideServer, Source: CCSourceSocket}
	for _, tc := range []struct {
		typ   TestType
		title string
	}{
		{TCPTest, tcpTableTitle},
		{TCPFastOpenTest, tcpFastOpenTableTitle},
		{TLSFastOpenTest, tlsFastOpenTableTitle},
	} {
		out := captureStdoutOf(t, func() {
			PrintGroupedResults(GroupResultsByType([]TestResult{bidirTCPWithCC(tc.typ, up, down)}))
		})
		if !strings.Contains(out, tc.title) {
			t.Fatalf("%s: table missing:\n%s", tc.typ, out)
		}
		rows := tableRowLines(out)
		buf, cc := rowIndex(rows, "TCP Send Buffer"), rowIndex(rows, congestionRowMetric)
		if buf < 0 || cc != buf+1 {
			t.Fatalf("%s: Congestion Control row at %d, want right after TCP Send Buffer (%d):\n%s", tc.typ, cc, buf, out)
		}
		row := rows[cc]
		if !strings.Contains(row, "cubic (client)") || !strings.Contains(row, "bbr (server)") ||
			strings.Index(row, "cubic (client)") > strings.Index(row, "bbr (server)") {
			t.Errorf("%s: cells must read Up then Down: %q", tc.typ, row)
		}
		if !strings.Contains(out, "Congestion control: Up = client's sender, Down = server's") {
			t.Errorf("%s: footnote missing:\n%s", tc.typ, out)
		}

		for _, forbidden := range []string{"? =", "mixed:", "unknown ("} {
			if strings.Contains(out, forbidden) {
				t.Errorf("%s: unexpected %q:\n%s", tc.typ, forbidden, out)
			}
		}
	}
}

// Results without congestion data render neither its row nor its footnote.
func TestCongestionRowAbsentWithoutData(t *testing.T) {
	out := captureStdoutOf(t, func() {
		PrintGroupedResults(GroupResultsByType([]TestResult{bidirTCPWithCC(TCPTest, nil, nil)}))
	})
	if strings.Contains(out, congestionRowMetric) || strings.Contains(out, "Congestion control") {
		t.Errorf("no CC data must mean no row and no note:\n%s", out)
	}
	quic := bidirQUICWithCC(nil, nil)
	out = captureStdoutOf(t, func() { DisplayQUICResults([]TestResult{quic}) })
	if strings.Contains(out, congestionRowMetric) || strings.Contains(out, "Congestion control") {
		t.Errorf("QUIC: no CC data must mean no row and no note:\n%s", out)
	}
}

// One leg with a value is enough: the other leg's cell reads "-".
func TestCongestionRowPartialLegs(t *testing.T) {
	up := &CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket}
	out := captureStdoutOf(t, func() { DisplayTCPResults([]TestResult{bidirTCPWithCC(TCPTest, up, nil)}) })
	rows := tableRowLines(out)
	i := rowIndex(rows, congestionRowMetric)
	if i < 0 {
		t.Fatalf("row missing:\n%s", out)
	}
	if !strings.HasSuffix(strings.TrimSpace(rows[i]), "- │") {
		t.Errorf("Down cell must be '-': %q", rows[i])
	}
}

// An absent server congestion report renders an explicit unknown value
// and explanation. Mixed legs list algorithm counts; inferred values have
// a legend describing their source.
func TestCongestionNotesExplainCells(t *testing.T) {
	old := &CongestionControl{Side: CCSideServer, Source: CCSourceUnknown, Detail: DetailOlderServer}
	mixed := MergeCongestion([]*CongestionControl{
		{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket},
		{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket},
		{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket},
		{Algorithm: "reno", Side: CCSideClient, Source: CCSourceSocket},
	})
	out := captureStdoutOf(t, func() { DisplayTCPResults([]TestResult{bidirTCPWithCC(TCPTest, mixed, old)}) })
	for _, want := range []string{
		"mixed (client)",
		"unknown (old server)",
		"  mixed: Large Up cubic 3, reno 1",
		"  unknown (old server): the server predates congestion reporting",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}

	darwin := &CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSystemDefault, Detail: "net.inet.tcp.use_newreno=0"}
	windows := &CongestionControl{Algorithm: "cubic", Side: CCSideServer, Source: CCSourceInferred, Detail: "Windows build 19045"}
	out = captureStdoutOf(t, func() { DisplayTCPResults([]TestResult{bidirTCPWithCC(TCPTest, darwin, windows)}) })
	for _, want := range []string{
		"cubic? (client)", "cubic? (server)",
		"  ? = host default, no per-socket query on this platform (net.inet.tcp.use_newreno=0); inferred, not read from the sender (Windows build 19045)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// A one-way table has no Down column, so the footnote says the cells are
// the client's sender.
func TestCongestionNotesOneWay(t *testing.T) {
	r := bidirTCPWithCC(TCPTest, &CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket}, nil)
	r.Download = nil
	out := captureStdoutOf(t, func() { DisplayTCPResults([]TestResult{r}) })
	if !strings.Contains(out, "Congestion control: the client's sender (upload only)") {
		t.Errorf("one-way footnote missing:\n%s", out)
	}
	for _, forbidden := range []string{" Up (", " Down", directionsFooter} {
		if strings.Contains(out, forbidden) {
			t.Errorf("one-way output must not contain %q:\n%s", forbidden, out)
		}
	}
}

// bidirQUICWithCC is a bidirectional Large QUIC result.
func bidirQUICWithCC(up, down *CongestionControl) TestResult {
	return TestResult{
		Type: QUICTest, Direction: DirectionUpload, Size: LargeTest, RequestSize: 10485760, Duration: 10,
		MinThroughput: 870.4, MeanThroughput: 880.9, MaxThroughput: 890.1, MeanLatency: 1.1, MaxJitter: 3.3,
		CongestionControl: up,
		Download: &TestResult{
			Type: QUICTest, Direction: DirectionDownload, Size: LargeTest, RequestSize: 262128, Duration: 10,
			MinThroughput: 800, MeanThroughput: 810, MaxThroughput: 820, CongestionControl: down,
		},
	}
}

// The QUIC table places congestion control after jitter and names its
// library controller. Missing download reports use a labelled inference.
func TestQUICTableShowsCongestionRow(t *testing.T) {
	lib := func(side CongestionSide) *CongestionControl {
		return &CongestionControl{Algorithm: "newreno", Side: side, Source: CCSourceLibrary, Detail: "quic-go v0.62.0"}
	}
	out := captureStdoutOf(t, func() { DisplayQUICResults([]TestResult{bidirQUICWithCC(lib(CCSideClient), lib(CCSideServer))}) })
	rows := tableRowLines(out)
	jitter, cc := rowIndex(rows, "Max Jitter (ms)"), rowIndex(rows, congestionRowMetric)
	if jitter < 0 || cc != jitter+1 {
		t.Fatalf("Congestion Control row at %d, want right after Max Jitter (%d):\n%s", cc, jitter, out)
	}
	if !strings.Contains(rows[cc], "newreno (client)") || !strings.Contains(rows[cc], "newreno (server)") {
		t.Errorf("cells: %q", rows[cc])
	}
	if !strings.Contains(out, "  QUIC: newreno, fixed by quic-go v0.62.0\n") || strings.Count(out, "QUIC: newreno") != 1 {
		t.Errorf("library note must appear exactly once:\n%s", out)
	}

	srv := lib(CCSideServer)
	srv.Detail = "quic-go v0.63.0"
	out = captureStdoutOf(t, func() { DisplayQUICResults([]TestResult{bidirQUICWithCC(lib(CCSideClient), srv)}) })
	if !strings.Contains(out, "QUIC: client newreno, fixed by quic-go v0.62.0; server newreno, fixed by quic-go v0.63.0") {
		t.Errorf("per-side library note missing:\n%s", out)
	}

	inferred := &CongestionControl{Algorithm: "newreno", Side: CCSideServer, Source: CCSourceInferred, Detail: "older server did not report; assuming the default NewReno controller"}
	out = captureStdoutOf(t, func() { DisplayQUICResults([]TestResult{bidirQUICWithCC(lib(CCSideClient), inferred)}) })
	for _, want := range []string{"newreno? (server)", "? = inferred, not read from the sender (older server did not report", "QUIC: newreno, fixed by quic-go v0.62.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// The congestion cells never widen a Large column beyond its header: the
// widest cell Cell renders fits within the header's width.
func TestCongestionCellFitsColumn(t *testing.T) {
	cells := []*CongestionControl{
		{Side: CCSideServer, Source: CCSourceUnknown, Detail: DetailOlderServer},
		{Algorithm: "newreno", Side: CCSideServer, Source: CCSourceInferred},
		{Algorithm: "mixed", Side: CCSideClient, Source: CCSourceSocket},
	}
	header := "Large Down (262128B)"
	for _, c := range cells {
		if n := utf8.RuneCountInString(c.Cell()); n > CongestionCellMaxRunes {
			t.Errorf("%q is %d runes", c.Cell(), n)
		}
	}
	if utf8.RuneCountInString(header) < utf8.RuneCountInString("unknown (old server)") {
		t.Errorf("header narrower than the old-server cell")
	}
}

// The bufferbloat table gains "Load Congestion Control" under the loaded
// columns (Downlink = server's sender, Uplink = client's), only when a
// phase reported one.
func TestBufferbloatLoadCongestionRow(t *testing.T) {
	r := TestResult{
		Type: BufferbloatTest, BaselineLatencyMs: 10, DownlinkLoadedLatencyMs: 30, LoadedUplinkLatencyMs: 40,
		BBCongestionUplink:   &CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket},
		BBCongestionDownlink: &CongestionControl{Side: CCSideServer, Source: CCSourceUnknown, Detail: DetailOlderServer},
	}
	out := captureStdoutOf(t, func() { DisplayBufferbloatResults([]TestResult{r}) })
	rows := tableRowLines(out)
	i := rowIndex(rows, "Load Congestion Control")
	if i < 0 {
		t.Fatalf("row missing:\n%s", out)
	}
	if !(strings.Index(rows[i], "unknown (old server)") < strings.Index(rows[i], "cubic (client)")) {
		t.Errorf("Downlink cell must precede Uplink cell: %q", rows[i])
	}

	r.BBCongestionDownlink = nil
	out = captureStdoutOf(t, func() { DisplayBufferbloatResults([]TestResult{r}) })
	if !strings.Contains(out, "Load Congestion Control") {
		t.Errorf("uplink-only row missing:\n%s", out)
	}

	r.BBCongestionUplink = nil
	out = captureStdoutOf(t, func() { DisplayBufferbloatResults([]TestResult{r}) })
	if strings.Contains(out, "Congestion") {
		t.Errorf("no CC must mean no row:\n%s", out)
	}
}

// The enhanced view inherits the row from the standard TCP and QUIC tables.
func TestEnhancedViewInheritsCongestionRow(t *testing.T) {
	up := &CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket}
	down := &CongestionControl{Algorithm: "bbr", Side: CCSideServer, Source: CCSourceSocket}
	out := captureStdoutOf(t, func() {
		PrintEnhancedResults(GroupResultsByType([]TestResult{bidirTCPWithCC(TCPTest, up, down)}))
	})
	if !strings.Contains(out, "bbr (server)") || !strings.Contains(out, "Congestion control: Up = client's sender") {
		t.Errorf("enhanced TCP view lost the congestion row:\n%s", out)
	}
}
