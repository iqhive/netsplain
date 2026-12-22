package common

import (
	"strings"
	"testing"
)

func TestFastOpenStatus(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name string
		r    TestResult
		want string
	}{
		{"no TFO", TestResult{}, "-"},
		{"used", TestResult{FastOpenAttempted: true, FastOpenStreams: 1, FastOpenUsedStreams: 1,
			TCPStreams: []TCPStreamDiag{{FastOpenAttempted: true, SYNData: &yes}}}, "used 1/1"},
		{"cookie on first contact", TestResult{FastOpenAttempted: true, FastOpenStreams: 1,
			TCPStreams: []TCPStreamDiag{{FastOpenAttempted: true, SYNData: &no, FastOpenClientFail: FastOpenFailCookieUnavailable}}}, "not used (cookie-unavailable) 0/1"},
		{"stalled", TestResult{FastOpenAttempted: true, FastOpenStreams: 2, FastOpenUsedStreams: 2, FastOpenStalledStreams: 1,
			TCPStreams: []TCPStreamDiag{{FastOpenAttempted: true, SYNData: &yes, Stalled: true}, {Stream: 1, FastOpenAttempted: true, SYNData: &yes}}}, "STALLED 1/2"},
		{"no kernel verdict", TestResult{FastOpenAttempted: true, FastOpenStreams: 1,
			TCPStreams: []TCPStreamDiag{{FastOpenAttempted: true}}}, "n/a (platform)"},
		{"older result, server verdict only", TestResult{FastOpenAttempted: true, FastOpenSuccessful: true}, "used"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FastOpenStatus(tc.r); got != tc.want {
				t.Fatalf("FastOpenStatus = %q, want %q", got, tc.want)
			}
		})
	}
}

// The Fast Open row appears only when a stream of the group tried TFO, in
// the upload column; the download column of the same size shows "-".
func TestTCPTableFastOpenRow(t *testing.T) {
	yes := true
	plain := TestResult{Type: TCPTest, Size: LargeTest, RequestSize: 1024, MeanThroughput: 100, Duration: 1, BytesSent: 1 << 20}
	out := captureStdoutOf(t, func() { DisplayTCPResults([]TestResult{plain}) })
	if strings.Contains(out, "Fast Open") {
		t.Fatalf("Fast Open row without Fast Open data:\n%s", out)
	}

	tfo := plain
	tfo.FastOpenAttempted = true
	tfo.FastOpenStreams, tfo.FastOpenUsedStreams = 1, 1
	tfo.TCPStreams = []TCPStreamDiag{{FastOpenAttempted: true, SYNData: &yes}}
	down := TestResult{Type: TCPTest, Size: LargeTest, Direction: DirectionDownload, RequestSize: 1024, MeanThroughput: 90, Duration: 1, BytesReceived: 1 << 20}
	tfo.Download = &down
	out = captureStdoutOf(t, func() { DisplayTCPResults([]TestResult{tfo}) })
	var row string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Fast Open") {
			row = line
		}
	}
	if row == "" {
		t.Fatalf("no Fast Open row:\n%s", out)
	}
	cells := strings.Split(row, "│")

	if len(cells) != 5 || strings.TrimSpace(cells[2]) != "used 1/1" || strings.TrimSpace(cells[3]) != "-" {
		t.Fatalf("Fast Open row %q, want used 1/1 under Up and - under Down", row)
	}
}

// The enhanced view lists the TFO streams one per row.
func TestEnhancedFastOpenStreams(t *testing.T) {
	yes := true
	r := TestResult{Type: TCPTest, Size: LargeTest, RequestSize: 1024, MeanThroughput: 0.5, Duration: 2, BytesSent: 60000,
		FastOpenAttempted: true, FastOpenStreams: 1, FastOpenUsedStreams: 1, FastOpenStalledStreams: 1,
		TCPStreams: []TCPStreamDiag{{FastOpenAttempted: true, SYNData: &yes, SYNBytes: 130, ReadyMs: 4.2, EarlyResponse: true, UploadMbps: 0.5,
			Kernel: &TCPKernelStats{BytesSent: 100000, BytesRetrans: 38000, TotalRTO: 4, SndCwnd: 2, SndSSThresh: 2}, Stalled: true, StallReason: "rto-stall"}}}
	out := captureStdoutOf(t, func() { printEnhancedTCPResultsTitled("ENHANCED TCP TEST RESULTS", []TestResult{r}) })
	for _, want := range []string{"TCP FAST OPEN STREAMS (UPLOAD)", "yes (130B)", "38.0", "2/2", "STALLED: rto-stall", "STALLED 1/1"} {
		if !strings.Contains(out, want) {
			t.Fatalf("enhanced output lacks %q:\n%s", want, out)
		}
	}

	noCounts := r.TCPStreams[0]
	noCounts.Kernel = &TCPKernelStats{NoRTOCounts: true, NoByteCounts: true, SndCwnd: 10}
	if cells := fastOpenStreamCells(noCounts); cells[3] != "?" || cells[4] != "?" {
		t.Errorf("unknown retransmitted share and RTOs shown as %q and %q, want ?", cells[3], cells[4])
	}

	r.TCPStreams[0].FastOpenAttempted = false
	r.FastOpenAttempted, r.FastOpenStreams, r.FastOpenUsedStreams, r.FastOpenStalledStreams = false, 0, 0, 0
	out = captureStdoutOf(t, func() { printEnhancedTCPResultsTitled("ENHANCED TCP TEST RESULTS", []TestResult{r}) })
	if strings.Contains(out, "FAST OPEN STREAMS") || strings.Contains(out, "Fast Open") {
		t.Fatalf("Fast Open sections without a TFO stream:\n%s", out)
	}
}
