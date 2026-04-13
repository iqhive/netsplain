package common

import (
	"testing"
	"time"
)

// HasConverged must be two-sided: a throughput collapse is not convergence.
func TestHasConvergedRejectsDrops(t *testing.T) {
	base := time.Now()
	mk := func(vals ...float64) []IntervalMetric {
		out := make([]IntervalMetric, len(vals))
		for i, v := range vals {
			out[i] = IntervalMetric{Timestamp: base.Add(time.Duration(i) * time.Second), Throughput: v}
		}
		return out
	}
	if HasConverged(mk(900, 900, 900, 400, 100), 3, 5, 0.01, 1) {
		t.Fatal("a collapsing throughput series was declared converged")
	}
	if HasConverged(mk(400, 940, 700, 600, 650), 3, 4, 0.01, 1) {
		t.Fatal("a slow-start trough was declared converged")
	}
	if !HasConverged(mk(500, 500, 500, 500, 500), 3, 4, 0.01, 1) {
		t.Fatal("a flat series must converge")
	}
}

// Zero-throughput intervals are real stalls and must reach the minimum.
func TestIntervalStatisticsKeepStalls(t *testing.T) {
	intervals := []IntervalMetric{{Throughput: 900}, {Throughput: 0}, {Throughput: 0}, {Throughput: 880}}
	minThr, avg, _, _, _, _ := CalculateIntervalStatistics(intervals)
	if minThr != 0 {
		t.Fatalf("min = %v, want 0 (the stall)", minThr)
	}
	if avg != 445 {
		t.Fatalf("avg = %v, want 445", avg)
	}
}

// An unmeasured direction must not be scored as 0 Mbit/s, and a missing
// latency sample must not read as a perfect link.
func TestSuitabilityHandlesUnknowns(t *testing.T) {
	m := SuitabilityFromMetrics(SuitabilityInput{LatencyMs: 10, JitterMs: 1, LossPct: 0, ThroughputDownlinkMbps: ThroughputNotMeasured, ThroughputUplinkMbps: 500})
	for _, k := range []string{"web", "video_conf", "4k", "gaming"} {
		if m[k] != "OK" {
			t.Fatalf("%s = %s with an unmeasured downlink, want OK", k, m[k])
		}
	}
	m = SuitabilityFromMetrics(SuitabilityInput{LatencyMs: 0, ThroughputDownlinkMbps: 100, ThroughputUplinkMbps: 100})
	for k, v := range m {
		if v != "N/A" {
			t.Fatalf("%s = %s without a latency sample, want N/A", k, v)
		}
	}
}

// MSS clamp results must survive grouping so the CLI can display them.
func TestGroupResultsByTypeKeepsMSSClamp(t *testing.T) {
	g := GroupResultsByType([]TestResult{{Type: MSSClampTest, MSSClampDetected: true, MSSClampHop: 3}})
	if len(g.MSSClampResults) != 1 {
		t.Fatalf("MSS clamp result dropped: %+v", g)
	}
}
