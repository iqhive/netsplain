package client

import (
	"math"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

func TestAggregateTCPUploads(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	streams := []common.TestResult{
		{StartTime: t0, EndTime: t0.Add(time.Second), Duration: 1, BytesSent: 1_250_000, MeanThroughput: 12},
		{StartTime: t0, EndTime: t0.Add(time.Second), Duration: 1, BytesSent: 1_250_000, BytesReceived: 1_250_000, MeanThroughput: 12},
	}

	got := aggregateTCPUploads(streams, nil, common.SmallTest, 2, 1024)
	if got.Direction != common.DirectionUpload || got.RequestSize != 1024 {
		t.Fatalf("identity fields: %+v", got)
	}
	if want := common.BytesToMbps(2_500_000, 1); !near(got.MeanThroughput, want) {
		t.Fatalf("MeanThroughput = %v, want bytes over the upload window %v", got.MeanThroughput, want)
	}

	streams[0].BytesReceived = 1_250_000
	intervals := []common.IntervalMetric{{Throughput: 8, BytesSent: 1}, {Throughput: 12, BytesSent: 1}, {Throughput: 10, BytesSent: 1}}
	got = aggregateTCPUploads(streams, intervals, common.SmallTest, 2, 1024)
	if !near(got.MeanThroughput, 20) {
		t.Fatalf("MeanThroughput = %v, want the upload bytes over the shared window", got.MeanThroughput)
	}
	if !near(got.MinThroughput, 8) || !near(got.MedianThroughput, 10) || !near(got.MaxThroughput, 12) {
		t.Fatalf("Min/Median/Max = %v/%v/%v, want 8/10/12 from the series", got.MinThroughput, got.MedianThroughput, got.MaxThroughput)
	}
	if len(got.IntervalMetrics) != 3 {
		t.Fatalf("IntervalMetrics = %d entries, want the series", len(got.IntervalMetrics))
	}
}
