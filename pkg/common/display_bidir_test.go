package common

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// bidirTCPFixture is one large TCP result with both legs measured, using
// representative bidirectional rates: up 943.0 Mbps, down 940.1 Mbps.
func bidirTCPFixture() []TestResult {
	start := time.Date(2020, 1, 1, 12, 0, 0, 0, time.UTC)
	down := &TestResult{
		Type: TCPTest, Direction: DirectionDownload, Size: LargeTest, Parallel: 1, RequestSize: 262128,
		StartTime: start.Add(10 * time.Second), EndTime: start.Add(20 * time.Second), Duration: 10.0,
		BytesSent: 1174405120, BytesReceived: 1174405120,
		MinThroughput: 936.8, MeanThroughput: 940.1, MedianThroughput: 940.0, MaxThroughput: 942.3,
		TimeToFirstByte: 0.38, TCPSendBufferKB: 4096, TCPSendBufferIsOSDefault: true,
		TCPTotalRetransmissions: 3, TCPRetransmissions: 3, TCPRetransmitMethod: "tcp_info (server)",
		IntervalMetrics: []IntervalMetric{{Timestamp: start.Add(11 * time.Second), Throughput: 939.5, BytesReceived: 117440000, PacketsReceived: 448}},
	}
	return []TestResult{{
		Type: TCPTest, Direction: DirectionUpload, Size: LargeTest, Parallel: 1, RequestSize: 10485760,
		StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 9.8,
		BytesSent: 1157627904, BytesReceived: 1157627904,
		MinThroughput: 941.2, MeanThroughput: 943.0, MedianThroughput: 943.1, MaxThroughput: 945.7,
		TimeToFirstByte: 0.41, TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true,
		TCPTotalRetransmissions: 2, TCPRetransmissions: 2, TCPRetransmitMethod: "tcp_info_linux",
		IntervalMetrics: []IntervalMetric{{Timestamp: start.Add(time.Second), Throughput: 942.0, BytesSent: 117760000, PacketsSent: 11}},
		Download:        down,
	}}
}

func bidirUDPFixture() []TestResult {
	down := &TestResult{
		Type: UDPTest, Direction: DirectionDownload, Size: LargeTest, Parallel: 1, RequestSize: 1400, Duration: 10.0,
		BytesSent: 125000000, BytesReceived: 124687500, PacketsSent: 89285, PacketsReceived: 89062,
		MinThroughput: 98.9, MeanThroughput: 99.75, MaxThroughput: 100.3, PacketLoss: 0.25,
		MinJitter: 0.04, MeanJitter: 0.31, MaxJitter: 2.2, PacketsLost: 6, PacketsReordered: 2, PayloadCorrupted: 1,
	}
	return []TestResult{{
		Type: UDPTest, Direction: DirectionUpload, Size: LargeTest, Parallel: 1, RequestSize: 1400, Duration: 10.0,
		BytesSent: 125000000, BytesReceived: 124875000, PacketsSent: 89285, PacketsReceived: 89196,
		MinThroughput: 98.1, MeanThroughput: 99.9, MaxThroughput: 100.0, PacketLoss: 0.1,
		MinJitter: 0.03, MeanJitter: 0.2, MaxJitter: 1.4, PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 1,
		Download: down,
	}}
}

func bidirQUICFixture() []TestResult {
	down := &TestResult{
		Type: QUICTest, Direction: DirectionDownload, Size: LargeTest, RequestSize: 65536, Duration: 10.0,
		BytesSent: 1090000000, BytesReceived: 1090000000, PacketsSent: 16632, PacketsReceived: 16632,
		MinThroughput: 860.2, MeanThroughput: 872.0, MaxThroughput: 881.5,
		MinLatency: 0.6, MeanLatency: 1.7, MedianLatency: 1.5, MaxLatency: 9.4,
		MinJitter: 0.05, MeanJitter: 0.45, MaxJitter: 5.1,
	}
	return []TestResult{{
		Type: QUICTest, Direction: DirectionUpload, Size: LargeTest, RequestSize: 10485760, Duration: 9.99,
		BytesSent: 1100000000, BytesReceived: 1100000000, PacketsSent: 16785, PacketsReceived: 16785,
		MinThroughput: 870.4, MeanThroughput: 880.9, MaxThroughput: 890.1,
		MinLatency: 0.4, MeanLatency: 1.1, MedianLatency: 0.9, MaxLatency: 6.5,
		MinJitter: 0.02, MeanJitter: 0.25, MaxJitter: 3.3,
		Download: down,
	}}
}

// mustContainAll fails for every want string missing from out.
func mustContainAll(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// mustContainNone fails for every forbidden string present in out.
func mustContainNone(t *testing.T, out string, forbidden ...string) {
	t.Helper()
	for _, f := range forbidden {
		if strings.Contains(out, f) {
			t.Errorf("output must not contain %q:\n%s", f, out)
		}
	}
}

// A bidirectional TCP result renders as an Up and a Down column per size,
// each reading its own leg, with the footer explaining the directions. The
// arithmetic mean of the two legs (941.55) must appear nowhere.
func TestDisplayTCPResultsUpAndDownColumns(t *testing.T) {
	out := captureStdoutOf(t, func() { DisplayTCPResults(bidirTCPFixture()) })
	mustContainAll(t, out,
		"Large Up (10485760B)", "Large Down (262128B)",
		"943.0", "940.1",
		"2560 (OS default)", "4096 (server default)",
		"1.08 GB", "1.09 GB",
		directionsFooter,
	)
	mustContainNone(t, out, "941.55", "941.5", "941.6", "failed")

	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Avg Throughput") {
			if !strings.Contains(line, "943.0") || !strings.Contains(line, "940.1") || strings.Index(line, "943.0") > strings.Index(line, "940.1") {
				t.Errorf("Avg Throughput row must be Up then Down: %q", line)
			}
		}
	}

	if strings.Count(out, directionsFooter) != 1 {
		t.Errorf("footer printed %d times, want 1:\n%s", strings.Count(out, directionsFooter), out)
	}
}

// UDP: loss, the three disjoint loss buckets and jitter are per column;
// QUIC: the Down latency is the server's round trip of its own frames.
func TestDisplayUDPAndQUICResultsUpAndDownColumns(t *testing.T) {
	udp := captureStdoutOf(t, func() { DisplayUDPResults(bidirUDPFixture()) })
	mustContainAll(t, udp,
		"Large Up (1400B)", "Large Down (1400B)", "99.9", "99.8", "0.100", "0.250",
		"Never Arrived (pkts)", "Out of Order (pkts)", "Corrupt (pkts)", directionsFooter)
	mustContainNone(t, udp, "0.175", "failed")
	for _, line := range strings.Split(udp, "\n") {
		if strings.Contains(line, "Packet Loss") && strings.Index(line, "0.100") > strings.Index(line, "0.250") {
			t.Errorf("Packet Loss row must be Up then Down: %q", line)
		}

		if strings.Contains(line, "Never Arrived (pkts)") {
			if !strings.Contains(line, "3") || !strings.Contains(line, "6") || strings.Index(line, "3") > strings.Index(line, "6") {
				t.Errorf("Never Arrived row must be Up then Down: %q", line)
			}
		}
		if strings.Contains(line, "Corrupt (pkts)") && !strings.Contains(line, "1") {
			t.Errorf("Corrupt row must show both legs: %q", line)
		}
	}

	quic := captureStdoutOf(t, func() { DisplayQUICResults(bidirQUICFixture()) })
	mustContainAll(t, quic, "Large Up (10485760B)", "Large Down (65536B)", "880.9", "872.0", directionsFooter)
	mustContainNone(t, quic, "876.45", "876.4", "876.5", "failed")
	for _, line := range strings.Split(quic, "\n") {
		if strings.Contains(line, "Avg Latency") && (!strings.Contains(line, "1.1") || !strings.Contains(line, "1.7")) {
			t.Errorf("Avg Latency row must carry the client RTT up and the server RTT down: %q", line)
		}
	}
}

// A clean UDP run still shows all four packet rows: the three disjoint
// buckets render a real 0, never a dash or a dropped row, so an observer can
// tell "we measured zero loss" from "we did not measure loss".
func TestDisplayUDPAlwaysShowsLossRows(t *testing.T) {
	clean := TestResult{
		Type: UDPTest, Direction: DirectionUpload, Size: SmallTest, Parallel: 1, RequestSize: 512,
		Duration: 10.0, MinThroughput: 1, MeanThroughput: 1, MaxThroughput: 1,
	}
	out := captureStdoutOf(t, func() { DisplayUDPResults([]TestResult{clean}) })
	mustContainAll(t, out, "Packet Loss (%)", "Never Arrived (pkts)", "Out of Order (pkts)", "Corrupt (pkts)")
	for _, metric := range []string{"Never Arrived (pkts)", "Out of Order (pkts)", "Corrupt (pkts)"} {
		var row string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, metric) {
				row = line
			}
		}
		if !strings.Contains(row, "0") {
			t.Errorf("%s row must show a real 0, not a dash: %q", metric, row)
		}
	}
}

// A download that failed still gets its column, filled with "failed", plus
// a footnote naming the size and the error; the upload figures are intact.
func TestDisplayFailedDownloadColumn(t *testing.T) {
	results := bidirTCPFixture()
	results[0].Download = nil
	results[0].DownloadError = "download: no data within 25s"

	out := captureStdoutOf(t, func() { DisplayTCPResults(results) })
	mustContainAll(t, out, "Large Up (10485760B)", "Large Down", "943.0", "Large download: failed (download: no data within 25s)", directionsFooter)
	mustContainNone(t, out, "Large Down (")

	cells := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "│") {
			cells += strings.Count(line, failedCell)
		}
	}
	if cells != 8 {
		t.Errorf("failed cells = %d, want 8:\n%s", cells, out)
	}

	if strings.Index(out, "Large download: failed") > strings.Index(out, directionsFooter) {
		t.Errorf("footnote must precede the footer:\n%s", out)
	}
}

// A size whose download failed is named under the DOWNLOAD blocks, where its
// cells read "-" and would otherwise pass for "not measured"; and a run whose
// every download failed still labels its blocks (UPLOAD)/(DOWNLOAD), because
// it was bidirectional, unlike a one-way run.
func TestEnhancedViewNamesFailedDownloads(t *testing.T) {
	large := bidirTCPFixture()[0]
	small := large
	small.Size, small.Download, small.DownloadError = SmallTest, nil, "download refused by server (busy)"
	out := captureStdoutOf(t, func() { PrintEnhancedResults(GroupResultsByType([]TestResult{small, large})) })
	note := "Small download: failed (download refused by server (busy)); its DOWNLOAD cells above read -"
	mustContainAll(t, out, "TCP THROUGHPUT ANALYSIS (UPLOAD)", "TCP THROUGHPUT ANALYSIS (DOWNLOAD)", note)
	if strings.Index(out, note) < strings.Index(out, "TCP INTERVAL METRICS SUMMARY (DOWNLOAD)") {
		t.Errorf("the failure note must follow the DOWNLOAD blocks:\n%s", out)
	}

	allFailed := large
	allFailed.Download, allFailed.DownloadError = nil, "download: no data within 25s"
	out = captureStdoutOf(t, func() { PrintEnhancedResults(GroupResultsByType([]TestResult{allFailed})) })
	mustContainAll(t, out,
		"TCP THROUGHPUT ANALYSIS (UPLOAD)", "TCP THROUGHPUT ANALYSIS (DOWNLOAD)",
		"CONNECTION TIMING DETAILS (UPLOAD)",
		"Large download: failed (download: no data within 25s); its DOWNLOAD cells above read -",
	)

	udp := bidirUDPFixture()[0]
	udp.Download, udp.DownloadError = nil, "download request unanswered"
	udp.IntervalMetrics = []IntervalMetric{{Throughput: 1}}
	out = captureStdoutOf(t, func() { PrintEnhancedResults(GroupResultsByType([]TestResult{udp})) })
	mustContainAll(t, out, "UDP INTERVAL METRICS SUMMARY (UPLOAD)", "Large download: failed (download request unanswered); its DOWNLOAD cells above read -")
}

// The enhanced view renders its three-column blocks once per leg,
// with direction labels and the server's download retransmit source.
func TestEnhancedViewSeparatesUploadAndDownloadBlocks(t *testing.T) {
	out := captureStdoutOf(t, func() { PrintEnhancedResults(GroupResultsByType(bidirTCPFixture())) })
	mustContainAll(t, out,
		"TCP THROUGHPUT ANALYSIS (UPLOAD)", "TCP THROUGHPUT ANALYSIS (DOWNLOAD)",
		"TCP RETRANSMISSION ANALYSIS (UPLOAD)", "TCP RETRANSMISSION ANALYSIS (DOWNLOAD)",
		"CONNECTION TIMING DETAILS (UPLOAD)", "CONNECTION TIMING DETAILS (DOWNLOAD)",
		"TCP INTERVAL METRICS SUMMARY (UPLOAD)", "TCP INTERVAL METRICS SUMMARY (DOWNLOAD)",
		"tcp_info_linux", "tcp_info (server)",
	)
	mustContainNone(t, out, "941.55", "941.5", "941.6")

	widths := map[string]int{
		"THROUGHPUT ANALYSIS":     116,
		"RETRANSMISSION ANALYSIS": 115,
		"CONNECTION TIMING":       115,
		"INTERVAL METRICS":        116,
	}
	for _, line := range strings.Split(out, "\n") {
		for key, want := range widths {
			if strings.Contains(line, key) && strings.HasPrefix(line, "│") {
				if got := len([]rune(line)); got != want {
					t.Errorf("title row %q is %d runes wide, want %d", line, got, want)
				}
			}
		}
	}

	if strings.Index(out, "TCP THROUGHPUT ANALYSIS (UPLOAD)") > strings.Index(out, "TCP THROUGHPUT ANALYSIS (DOWNLOAD)") {
		t.Errorf("upload block must precede the download block:\n%s", out)
	}

	udp := captureStdoutOf(t, func() {
		r := bidirUDPFixture()
		r[0].IntervalMetrics = []IntervalMetric{{Throughput: 1}}
		r[0].Download.IntervalMetrics = []IntervalMetric{{Throughput: 2}, {Throughput: 3}}
		PrintEnhancedResults(GroupResultsByType(r))
	})
	mustContainAll(t, udp, "UDP INTERVAL METRICS SUMMARY (UPLOAD)", "UDP INTERVAL METRICS SUMMARY (DOWNLOAD)")
}

// directionPair builds an upload result and its download leg whose every
// float64 field differs between the legs (.3 up, .7 down), so any cell that
// averaged the two would be a recognisable third number ending in .5.
func directionPair(testType TestType) TestResult {
	up := TestResult{
		Type: testType, Direction: DirectionUpload, Size: LargeTest, Parallel: 1, RequestSize: 10485760,
		BytesSent: 1157627904, BytesReceived: 1157627904, PacketsSent: 89285, PacketsReceived: 89000,
		TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true, TCPTotalRetransmissions: 2, TCPRetransmitMethod: "tcp_info_linux",
		PayloadCorrupted: 1,
		IntervalMetrics:  []IntervalMetric{{Throughput: 1}},
	}
	down := TestResult{
		Type: testType, Direction: DirectionDownload, Size: LargeTest, Parallel: 1, RequestSize: 262128,
		BytesSent: 1174405120, BytesReceived: 1170000000, PacketsSent: 91000, PacketsReceived: 90500,
		TCPSendBufferKB: 4096, TCPSendBufferIsOSDefault: true, TCPTotalRetransmissions: 5, TCPRetransmitMethod: "tcp_info (server)",
		PayloadCorrupted: 2,
		IntervalMetrics:  []IntervalMetric{{Throughput: 2}, {Throughput: 3}},
	}
	uv, dv := reflect.ValueOf(&up).Elem(), reflect.ValueOf(&down).Elem()
	for i := 0; i < uv.NumField(); i++ {
		if uv.Field(i).Kind() != reflect.Float64 {
			continue
		}
		uv.Field(i).SetFloat(100 + 7*float64(i) + 0.3)
		dv.Field(i).SetFloat(200 + 11*float64(i) + 0.7)
	}
	up.Download = &down
	return up
}

// Nothing in the standard or enhanced output may be the arithmetic mean of
// an Up and a Down figure: for every float field of the result, the mean
// of the two legs must not appear in any of the formats the tables use,
// while both legs' own means do.
func TestRenderedOutputNeverCombinesDirections(t *testing.T) {
	for _, testType := range []TestType{TCPTest, UDPTest, QUICTest} {
		t.Run(string(testType), func(t *testing.T) {
			r := directionPair(testType)
			grouped := GroupResultsByType([]TestResult{r})
			out := captureStdoutOf(t, func() { PrintGroupedResults(grouped) })
			out += captureStdoutOf(t, func() { PrintEnhancedResults(grouped) })

			mustContainAll(t, out, fmt.Sprintf("%.1f", r.MeanThroughput), fmt.Sprintf("%.1f", r.Download.MeanThroughput), directionsFooter)

			uv, dv := reflect.ValueOf(r), reflect.ValueOf(*r.Download)
			for i := 0; i < uv.NumField(); i++ {
				if uv.Field(i).Kind() != reflect.Float64 {
					continue
				}
				mean := (uv.Field(i).Float() + dv.Field(i).Float()) / 2
				for _, format := range []string{"%.1f", "%.2f", "%.3f"} {
					if s := fmt.Sprintf(format, mean); strings.Contains(out, s) {
						idx := strings.Index(out, s)
						t.Errorf("%s: mean of Up and Down (%s) appears in the output near %q", uv.Type().Field(i).Name, s, out[max(0, idx-40):min(len(out), idx+20)])
					}
				}
			}
		})
	}
}

// Progress reports name the direction and label received bytes when
// present. Reports without a direction use the undirected label.
// PrintProgress stays silent off a terminal.
func TestPrintProgressDirectionLabel(t *testing.T) {
	down := formatProgressLine(TestProgress{TestType: TCPTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "running", Progress: 50, CurrentRate: 940.1, BytesReceived: 1288490188, ElapsedTime: 5}, 78)
	mustContainAll(t, down, "[TCP LARGE DOWN]", "| recv 1.20 GB", "| 940.1 Mbps", "| 5.0s")
	mustContainNone(t, down, "[TCP LARGE]", "[TCP LARGE UP]")

	up := formatProgressLine(TestProgress{TestType: TCPTest, TestSize: LargeTest, Direction: DirectionUpload, Progress: 50, BytesSent: 1288490188}, 78)
	mustContainAll(t, up, "[TCP LARGE UP]", "| 1.20 GB")
	mustContainNone(t, up, "recv")

	plain := formatProgressLine(TestProgress{TestType: TCPTest, TestSize: LargeTest, Progress: 50, BytesSent: 1288490188}, 78)
	mustContainAll(t, plain, "[TCP LARGE] 50.0% ", "| 1.20 GB")
	mustContainNone(t, plain, "recv", " UP]", " DOWN]")

	pkts := formatProgressLine(TestProgress{TestType: UDPTest, TestSize: SmallTest, Direction: DirectionDownload, Progress: 10, PacketsReceived: 1234, LossPct: 0.25}, 78)
	mustContainAll(t, pkts, "[UDP SMALL DOWN]", "| recv 1234 pkts", "loss=0.25%")

	for _, line := range []string{down, up, plain, pkts} {
		if n := len([]rune(line)); n > 78 {
			t.Errorf("progress line is %d runes wide, want <= 78: %q", n, line)
		}
	}

	if out := captureStdoutOf(t, func() {
		PrintProgress(TestProgress{TestType: TCPTest, TestSize: LargeTest, Direction: DirectionDownload})
	}); out != "" {
		t.Errorf("PrintProgress wrote to a non-terminal stdout: %q", out)
	}
}

// The column helpers never let a failed column reach a formatter.
func TestColumnCellsAndAnyColumn(t *testing.T) {
	cols := []resultColumn{
		{Size: LargeTest, Dir: DirectionUpload, R: &TestResult{MeanThroughput: 1, TCPSendBufferKB: 10}},
		{Size: LargeTest, Dir: DirectionDownload, Failed: "download: boom"},
	}
	calls := 0
	cells := columnCells(cols, func(c resultColumn) string { calls++; return "x" })
	if calls != 1 || len(cells) != 2 || cells[0] != "x" || cells[1] != failedCell {
		t.Fatalf("columnCells = %q after %d calls", cells, calls)
	}
	if !anyColumn(cols, func(r TestResult) bool { return r.TCPSendBufferKB > 0 }) {
		t.Fatal("anyColumn missed the upload column")
	}
	if anyColumn(cols, func(r TestResult) bool { return r.PayloadCorrupted > 0 }) {
		t.Fatal("anyColumn matched nothing that holds")
	}
	if got := formatTCPSendBuffer(resultColumn{Dir: DirectionDownload, R: &TestResult{TCPSendBufferKB: 4096, TCPSendBufferIsOSDefault: true}}); got != "4096 (server default)" {
		t.Errorf("download default buffer = %q", got)
	}
	if got := formatTCPSendBuffer(resultColumn{Dir: DirectionDownload, R: &TestResult{TCPSendBufferKB: 4096}}); got != "4096" {
		t.Errorf("download requested buffer = %q", got)
	}
	if got := formatTCPSendBuffer(resultColumn{Dir: DirectionUpload, R: &TestResult{TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true}}); got != "2560 (OS default)" {
		t.Errorf("upload default buffer = %q", got)
	}
	up, down, failed := splitDirections(bidirTCPFixture())
	if len(up) != 1 || len(down) != 1 || len(failed) != 0 || down[LargeTest].Direction != DirectionDownload || up[LargeTest].Direction != DirectionUpload {
		t.Fatalf("splitDirections = %+v / %+v / %+v", up, down, failed)
	}
	if _, down, failed := splitDirections(oneWayTCPFixture()); len(down) != 0 || len(failed) != 0 {
		t.Fatal("a one-way run has no download map and no failures")
	}
	refused := bidirTCPFixture()[0]
	refused.Download, refused.DownloadError = nil, "download refused by server (busy)"
	if _, down, failed := splitDirections([]TestResult{refused}); len(down) != 0 || failed[LargeTest] != refused.DownloadError {
		t.Fatalf("a failed download must be reported by size: down=%+v failed=%+v", down, failed)
	}
	if directionWord(DirectionUpload) != "Up" || directionWord(DirectionDownload) != "Down" || directionWord("") != "" {
		t.Fatal("directionWord labels")
	}
}
