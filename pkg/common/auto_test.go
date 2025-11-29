package common

import (
	"testing"
	"time"
)

func TestHasConverged_InsufficientData(t *testing.T) {
	ints := makeIntervals([]float64{100, 100}, time.Now(), time.Second)
	if HasConverged(ints, 3, 5, 0.01, 1) {
		t.Fatalf("expected not converged with insufficient Y window coverage")
	}
}

func TestHasConverged_WhenStableBelowThreshold(t *testing.T) {
	ints := makeIntervals([]float64{100, 100, 101, 100, 101, 100, 100}, time.Now(), time.Second)
	if !HasConverged(ints, 3, 5, 0.01, 1) {
		t.Fatalf("expected converged when xAvg within 1%% of yAvg")
	}
}

func TestHasConverged_WhenAboveThreshold(t *testing.T) {
	ints := makeIntervals([]float64{100, 100, 101, 102, 110, 111, 112}, time.Now(), time.Second)
	if HasConverged(ints, 3, 5, 0.01, 1) {
		t.Fatalf("expected not converged when xAvg significantly higher than yAvg")
	}
}

func TestHasConverged_ZeroOrNegativeParams(t *testing.T) {
	ints := makeIntervals([]float64{100, 100, 100, 100, 100}, time.Now(), time.Second)
	if HasConverged(ints, 0, 5, 0.01, 1) {
		t.Fatalf("expected not converged for zero xSec")
	}
	if HasConverged(ints, 3, 0, 0.01, 1) {
		t.Fatalf("expected not converged for zero ySec")
	}
	if HasConverged(ints, 3, 5, -0.01, 1) {
		t.Fatalf("expected not converged for negative threshold")
	}
}
