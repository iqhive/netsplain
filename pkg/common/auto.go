// Package common defines measurement results, options, and shared utilities.
package common

import "time"

func windowAverages(intervals []IntervalMetric, now time.Time, recentSec, baselineSec int, stepSec float64) (float64, float64, float64, float64) {
	var recentSum float64
	var baselineSum float64
	var recentDur float64
	var baselineDur float64
	var accumulated float64
	prev := now
	for i := len(intervals) - 1; i >= 0; i-- {
		ts := intervals[i].Timestamp
		d := prev.Sub(ts).Seconds()
		if d <= 0 {
			d = stepSec
		}
		accumulated += d
		if accumulated <= float64(baselineSec) {
			baselineSum += intervals[i].Throughput * d
			baselineDur += d
		}
		if accumulated <= float64(recentSec) {
			recentSum += intervals[i].Throughput * d
			recentDur += d
		}
		prev = ts
		if accumulated >= float64(baselineSec) && accumulated >= float64(recentSec) {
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
	if baselineDur < float64(baselineSec) {
		return false
	}
	if recentDur <= 0 || baselineAvg <= 0 {
		return false
	}
	return recentAvg <= baselineAvg*(1.0+threshold)
}
