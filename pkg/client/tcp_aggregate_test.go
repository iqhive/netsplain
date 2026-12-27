package client

import (
	"math"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

// The download leg aggregates the per-stream Download objects on their own:
// client receive rates are put together, the server's sender-side fields are
// folded the same way as the client's are for the upload, and the payload
// unit is the server's frame length rather than the upload chunk size.
func TestAggregateTCPStreamsDownloadLeg(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	streams := []common.TestResult{
		{
			StartTime: t0, EndTime: t0.Add(2 * time.Second), Duration: 2,
			BytesSent: 2_000_000, BytesReceived: 1_500_000, MeanThroughput: 6,
			RequestSize: 262128, TCPSendBufferKB: 4096,
			TCPTotalRetransmissions: 2, TCPRetransmissions: 2, TCPRetransmitMethod: "tcp_info (server)",
			TimeToFirstByte: 1,
		},
		{
			StartTime: t0.Add(100 * time.Millisecond), EndTime: t0.Add(2100 * time.Millisecond), Duration: 2,
			BytesSent: 2_000_000, BytesReceived: 1_000_000, MeanThroughput: 4,
			RequestSize: 262128, TCPTotalRetransmissions: 3, TCPRetransmissions: 3, TCPRetransmitMethod: "tcp_info (server)",
			Aborted: "write-stalled", TimeToFirstByte: 3,
		},
	}

	got := aggregateTCPStreams(streams, nil, common.DirectionDownload, common.TCPTest, common.LargeTest, 2, 0)

	if got.Direction != common.DirectionDownload || got.Type != common.TCPTest || got.Size != common.LargeTest || got.Parallel != 2 {
		t.Fatalf("identity fields: %+v", got)
	}
	if got.BytesReceived != 2_500_000 || got.BytesSent != 4_000_000 {
		t.Fatalf("bytes: received %d sent %d", got.BytesReceived, got.BytesSent)
	}
	// 2.5 MB over the 2.1 s in which either stream ran.
	if want := common.BytesToMbps(2_500_000, 2.1); !near(got.MeanThroughput, want) || !near(got.MinThroughput, want) || !near(got.MedianThroughput, want) || !near(got.MaxThroughput, want) {
		t.Fatalf("throughput without a series must be the mean %v throughout: %+v", want, got)
	}
	if got.RequestSize != 262128 {
		t.Fatalf("RequestSize = %d, want the server's frame payload length", got.RequestSize)
	}
	if got.TCPSendBufferKB != 4096 || got.TCPTotalRetransmissions != 5 || got.TCPRetransmissions != 5 || got.TCPRetransmitMethod != "tcp_info (server)" {
		t.Fatalf("server socket fields: %+v", got)
	}
	if got.Aborted != "write-stalled" {
		t.Fatalf("Aborted = %q, want the first non-empty stream value", got.Aborted)
	}
	if !near(got.Duration, 2.1) || !got.StartTime.Equal(t0) || !got.EndTime.Equal(t0.Add(2100*time.Millisecond)) {
		t.Fatalf("window: %v..%v (%.3fs)", got.StartTime, got.EndTime, got.Duration)
	}
	if !near(got.TimeToFirstByte, 2) {
		t.Fatalf("TimeToFirstByte = %v, want the per-stream mean", got.TimeToFirstByte)
	}
	if got.Download != nil || got.DownloadError != "" || got.IntervalMetrics != nil {
		t.Fatalf("a leg aggregate must not nest or carry a series it was not given: %+v", got)
	}
}

// The upload leg puts the delivered rates together, falling back to sent
// bytes over the client window when a server did not report, with
// Min/Median/Max taken from the interval series when there is one.
func TestAggregateTCPStreamsUploadLeg(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	streams := []common.TestResult{
		{StartTime: t0, EndTime: t0.Add(time.Second), Duration: 1, BytesSent: 1_250_000, MeanThroughput: 10},
		{StartTime: t0, EndTime: t0.Add(time.Second), Duration: 1, BytesSent: 1_250_000, BytesReceived: 1_250_000, MeanThroughput: 10},
	}

	got := aggregateTCPStreams(streams, nil, common.DirectionUpload, common.TCPTest, common.SmallTest, 2, 1024)
	if got.Direction != common.DirectionUpload || got.RequestSize != 1024 {
		t.Fatalf("identity fields: %+v", got)
	}
	if want := common.BytesToMbps(2_500_000, 1); !near(got.MeanThroughput, want) {
		t.Fatalf("MeanThroughput = %v, want the sent-bytes fallback %v", got.MeanThroughput, want)
	}

	streams[0].BytesReceived = 1_250_000
	intervals := []common.IntervalMetric{{Throughput: 8, BytesSent: 1}, {Throughput: 12, BytesSent: 1}, {Throughput: 10, BytesSent: 1}}
	got = aggregateTCPStreams(streams, intervals, common.DirectionUpload, common.TCPTest, common.SmallTest, 2, 1024)
	if !near(got.MeanThroughput, 20) {
		t.Fatalf("MeanThroughput = %v, want the summed delivered rates", got.MeanThroughput)
	}
	if !near(got.MinThroughput, 8) || !near(got.MedianThroughput, 10) || !near(got.MaxThroughput, 12) {
		t.Fatalf("Min/Median/Max = %v/%v/%v, want 8/10/12 from the series", got.MinThroughput, got.MedianThroughput, got.MaxThroughput)
	}
	if len(got.IntervalMetrics) != 3 {
		t.Fatalf("IntervalMetrics = %d entries, want the series", len(got.IntervalMetrics))
	}
}

// Streams that run side by side add up. One that was late to connect ran on
// alone, with the link to itself, so the total must not count it as if it
// had shared the link all along: that reported more than the link carries.
func TestCombinedRateOfLateStreams(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	stream := func(from, to time.Duration, mbps float64) common.TestResult {
		return common.TestResult{StartTime: t0.Add(from), EndTime: t0.Add(to), MeanThroughput: mbps}
	}
	const s = time.Second
	for _, tt := range []struct {
		name    string
		streams []common.TestResult
		want    float64
	}{
		{"one stream", []common.TestResult{stream(0, 10*s, 90)}, 90},
		{"side by side", []common.TestResult{stream(0, 10*s, 60), stream(0, 10*s, 30)}, 90},
		// A 100 Mbps link, all of it in use all the time.
		{"one after the other", []common.TestResult{stream(0, s, 100), stream(s, 2*s, 100)}, 100},
		{"half overlapping", []common.TestResult{stream(s, 3*s, 75), stream(0, 2*s, 75)}, 100},
		{"a pause in between", []common.TestResult{stream(0, s, 100), stream(4*s, 5*s, 100)}, 100},
		{"one inside the other", []common.TestResult{stream(0, 4*s, 75), stream(s, 3*s, 50)}, 100},
		{"no times known", []common.TestResult{{MeanThroughput: 60}, {MeanThroughput: 30}}, 90},
		{"no streams", nil, 0},
	} {
		if got := combinedRate(tt.streams); !near(got, tt.want) {
			t.Errorf("%s: %v Mbps, want %v", tt.name, got, tt.want)
		}
	}
}

// The Fast Open post-processing only touches the Fast Open fields of the
// aggregate it is given.
func TestApplyFastOpenAggregate(t *testing.T) {
	streams := []common.TestResult{
		{FastOpenAttempted: true, FastOpenDataSent: 100, MTU: 0},
		{FastOpenAttempted: true, FastOpenDataSent: 200, FastOpenSuccessful: true, MTU: 1500},
		{FastOpenAttempted: true, FastOpenDataSent: 300, MTU: 1400},
	}
	total := common.TestResult{MeanThroughput: 42}
	applyFastOpenAggregate(&total, streams)
	if !total.FastOpenAttempted || total.FastOpenDataSent != 600 || !total.FastOpenSuccessful || total.MTU != 1500 || !near(total.MeanThroughput, 42) {
		t.Fatalf("got %+v", total)
	}

	plain := common.TestResult{}
	applyFastOpenAggregate(&plain, []common.TestResult{{}, {}})
	if plain.FastOpenAttempted || plain.FastOpenSuccessful {
		t.Fatalf("plain streams marked as Fast Open: %+v", plain)
	}
}

// The per-stream diagnostics come up to the aggregate in stream order with
// the counts the tables and the detector read: streams that tried TFO,
// streams whose SYN data the kernel confirmed, and those of them that
// stalled. A stream result without diagnostics counts from its own flags.
func TestApplyFastOpenAggregateStreams(t *testing.T) {
	yes, no := true, false
	streams := []common.TestResult{
		{FastOpenAttempted: true, FastOpenSuccessful: true, TCPStreams: []common.TCPStreamDiag{{Stream: 2, FastOpenAttempted: true, SYNData: &yes, Stalled: true}}},
		{FastOpenAttempted: true, TCPStreams: []common.TCPStreamDiag{{Stream: 0, FastOpenAttempted: true, SYNData: &no, FastOpenClientFail: common.FastOpenFailCookieUnavailable}}},
		{FastOpenAttempted: true, FastOpenSuccessful: true, TCPStreams: []common.TCPStreamDiag{{Stream: 1, FastOpenAttempted: true, SYNData: &yes}}},
		{TCPStreams: []common.TCPStreamDiag{{Stream: 3, SYNData: &no, Stalled: true}}},
	}
	var total common.TestResult
	applyFastOpenAggregate(&total, streams)
	if total.FastOpenStreams != 3 || total.FastOpenUsedStreams != 2 || total.FastOpenStalledStreams != 1 {
		t.Fatalf("streams/used/stalled = %d/%d/%d, want 3/2/1", total.FastOpenStreams, total.FastOpenUsedStreams, total.FastOpenStalledStreams)
	}
	if !total.FastOpenAttempted || !total.FastOpenSuccessful {
		t.Fatalf("aggregate flags: %+v", total)
	}
	if len(total.TCPStreams) != 4 {
		t.Fatalf("%d TCPStreams, want all 4", len(total.TCPStreams))
	}
	for i, d := range total.TCPStreams {
		if d.Stream != i {
			t.Fatalf("TCPStreams[%d].Stream = %d, want stream order", i, d.Stream)
		}
	}

	// Stream results without diagnostics.
	var legacy common.TestResult
	applyFastOpenAggregate(&legacy, []common.TestResult{{FastOpenAttempted: true, FastOpenSuccessful: true}, {FastOpenAttempted: true}})
	if legacy.FastOpenStreams != 2 || legacy.FastOpenUsedStreams != 1 || legacy.TCPStreams != nil {
		t.Fatalf("legacy aggregate: %+v", legacy)
	}
}

// A stream's sent bytes are never below what the server received: on
// Windows a write the send window's deadline cancels reports 0 bytes
// even when part of the write reached the receiver.
func TestApplyClientWindowSentCoversDelivered(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	out := tcpUploadOutcome{bytesSent: 999000, sendStart: t0, sendEnd: t0.Add(time.Second)}
	r := common.TestResult{BytesReceived: 1000000, Duration: 1}
	applyClientWindow(&r, out, 1024)
	if r.BytesSent != 1000000 {
		t.Fatalf("BytesSent = %d, want the server-delivered 1000000", r.BytesSent)
	}
	r = common.TestResult{BytesReceived: 1000, Duration: 1}
	applyClientWindow(&r, tcpUploadOutcome{bytesSent: 5000, sendStart: t0, sendEnd: t0.Add(time.Second)}, 1024)
	if r.BytesSent != 5000 {
		t.Fatalf("BytesSent = %d, want the client's own 5000 (more sent than delivered)", r.BytesSent)
	}
}
