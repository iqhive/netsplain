package common

import (
	"testing"
	"time"
)

func makeIntervals(vals []float64, start time.Time, step time.Duration) []IntervalMetric {
	ints := make([]IntervalMetric, 0, len(vals))
	t := start
	for _, v := range vals {
		ints = append(ints, IntervalMetric{
			Timestamp:  t,
			Throughput: v,
		})
		t = t.Add(step)
	}
	return ints
}

func TestHasConverged_NotEnoughHistory(t *testing.T) {
	start := time.Now()
	ints := makeIntervals([]float64{100, 100}, start, time.Second)
	if HasConverged(ints, 3, 5, 0.01, 1) {
		t.Fatalf("expected not converged with insufficient history")
	}
}

func TestHasConverged_Converged(t *testing.T) {
	start := time.Now()
	vals := []float64{100, 100, 100, 101, 100, 100}
	ints := makeIntervals(vals, start, time.Second)
	if !HasConverged(ints, 3, 5, 0.01, 1) {
		t.Fatalf("expected converged")
	}
}

func TestHasConverged_NotConverged(t *testing.T) {
	start := time.Now()
	vals := []float64{100, 100, 100, 120, 121, 122}
	ints := makeIntervals(vals, start, time.Second)
	if HasConverged(ints, 3, 5, 0.01, 1) {
		t.Fatalf("expected not converged")
	}
}
