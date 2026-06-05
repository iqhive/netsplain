package client

import (
	"math"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

// The download leg aggregates the per-stream Download objects on their own:
// client receive rates are summed, the server's sender-side fields are folded
// the same way as the client's are for the upload, and the payload unit is
// the server's frame length rather than the upload chunk size.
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
	if !near(got.MeanThroughput, 10) || !near(got.MinThroughput, 10) || !near(got.MedianThroughput, 10) || !near(got.MaxThroughput, 10) {
		t.Fatalf("throughput without a series must be the summed mean throughout: %+v", got)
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

// The upload leg keeps its semantics: the sum of delivered rates, falling
// back to sent bytes over the client window when a server did not report,
// with Min/Median/Max taken from the interval series when there is one.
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

func TestApplyFastOpenAggregate(t *testing.T) {
	streams := []common.TestResult{
		{FastOpenDataSent: 100, MTU: 0},
		{FastOpenDataSent: 200, FastOpenSuccessful: true, MTU: 1500},
		{FastOpenDataSent: 300, MTU: 1400},
	}
	total := common.TestResult{MeanThroughput: 42}
	applyFastOpenAggregate(&total, streams)
	if total.FastOpenDataSent != 600 || !total.FastOpenSuccessful || total.MTU != 1500 || !near(total.MeanThroughput, 42) {
		t.Fatalf("got %+v", total)
	}
}
