// Package common defines measurement results, options, and shared utilities.
package common

import (
	"math"
	"time"
)

// windowAverages returns time-weighted throughput over the most recent
// recentSec and baselineSec seconds, ending at now, and each window's
// covered interval duration. Intervals crossing a window boundary contribute
// only their overlapping portion.
func windowAverages(intervals []IntervalMetric, now time.Time, recentSec, baselineSec int, stepSec float64) (float64, float64, float64, float64) {
	var recentSum, baselineSum float64
	var recentDur, baselineDur float64
	recentWin := float64(recentSec)
	baselineWin := float64(baselineSec)
	var accumulated float64
	prev := now
	for i := len(intervals) - 1; i >= 0; i-- {
		ts := intervals[i].Timestamp
		d := prev.Sub(ts).Seconds()
		if d <= 0 {
			d = stepSec
		}
		if d <= 0 {
			prev = ts
			continue
		}
		start := accumulated
		accumulated += d

		if portion := clampPortion(start, d, baselineWin); portion > 0 {
			baselineSum += intervals[i].Throughput * portion
			baselineDur += portion
		}
		if portion := clampPortion(start, d, recentWin); portion > 0 {
			recentSum += intervals[i].Throughput * portion
			recentDur += portion
		}
		prev = ts
		if accumulated >= baselineWin && accumulated >= recentWin {
			break
		}
	}
	var recentAvg, baselineAvg float64
	if recentDur > 0 {
		recentAvg = recentSum / recentDur
	}
	if baselineDur > 0 {
		baselineAvg = baselineSum / baselineDur
	}
	return recentAvg, baselineAvg, recentDur, baselineDur
}

// clampPortion returns how much of an interval that starts `start` seconds
// before now and lasts d seconds lies within the last `window` seconds.
func clampPortion(start, d, window float64) float64 {
	if start >= window {
		return 0
	}
	if start+d <= window {
		return d
	}
	return window - start
}

// windowTolerance absorbs floating-point rounding in the covered-duration
// comparison so a window that is fully covered is never rejected.
const windowTolerance = 1e-6

// HasConverged reports whether the throughput over the most recent recentSec
// seconds is within threshold (a fraction, e.g. 0.01 for 1%) of the average
// over the last baselineSec seconds. It requires the baseline window to be
// fully covered by interval data.
func HasConverged(intervals []IntervalMetric, recentSec, baselineSec int, threshold float64, monitoringIntervalSec int) bool {
	if recentSec <= 0 || baselineSec <= 0 || threshold < 0 {
		return false
	}
	if len(intervals) == 0 {
		return false
	}
	now := intervals[len(intervals)-1].Timestamp
	step := float64(monitoringIntervalSec)
	recentAvg, baselineAvg, recentDur, baselineDur := windowAverages(intervals, now, recentSec, baselineSec, step)
	if baselineDur+windowTolerance < float64(baselineSec) {
		return false
	}
	if recentDur <= 0 || baselineAvg <= 0 {
		return false
	}

	return math.Abs(recentAvg-baselineAvg) <= baselineAvg*threshold
}
