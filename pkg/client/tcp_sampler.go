package client

import (
	"context"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// samplerConfig drives runRateSampler. The auto fields are only consulted
// when auto is set: they reproduce --mode auto's plateau detection for the
// leg being sampled, and onPlateau is called at most once, from the sampler
// goroutine, with a copy of the series so far.
type samplerConfig struct {
	interval time.Duration

	auto             bool
	autoShort        int
	autoLong         int
	minAutoRun       int
	maxTimeToPlateau int
	onPlateau        func(elapsed, rate float64, intervals []common.IntervalMetric)
}

// runRateSampler samples leg d every cfg.interval from the leg's start
// until ctx cancellation or the leg's end. A final partial interval is kept
// only if it spans at least half an interval. Upload intervals contain
// BytesSent/PacketsSent; download intervals contain BytesReceived/PacketsReceived.
func runRateSampler(ctx context.Context, stats *tcpRunStats, d common.Direction, cfg samplerConfig) []common.IntervalMetric {
	interval := cfg.interval
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var series []common.IntervalMetric
	var lastTime time.Time
	var lastBytes, lastUnits int64
	plateauReached := false

	sample := func(p tcpPhaseCounters, now time.Time) {
		if lastTime.IsZero() {
			lastTime = p.start
		}
		intervalDur := now.Sub(lastTime).Seconds()
		if intervalDur <= 0 {
			return
		}
		bytes := p.bytes - lastBytes
		units := p.units - lastUnits
		m := common.IntervalMetric{
			Timestamp:  now,
			Throughput: common.BytesToMbps(bytes, intervalDur),
		}
		switch {
		case d == common.DirectionDownload:
			m.BytesReceived = bytes
			m.PacketsReceived = units

		default:
			m.BytesSent = bytes
			m.PacketsSent = units
		}
		series = append(series, m)
		lastTime = now
		lastBytes = p.bytes
		lastUnits = p.units
	}

	finish := func() {
		p := stats.snapshot(d)
		if p.start.IsZero() {
			return
		}
		end := p.end
		if p.active > 0 || end.IsZero() {
			end = time.Now()
		}
		if lastTime.IsZero() {
			lastTime = p.start
		}
		if end.Sub(lastTime) >= interval/2 {
			sample(p, end)
		}
	}

	for {
		select {
		case <-ctx.Done():
			finish()
			return series
		case <-ticker.C:
			p := stats.snapshot(d)
			if p.start.IsZero() {
				continue
			}
			if p.active == 0 && !p.end.IsZero() {
				finish()
				return series
			}
			now := time.Now()
			sample(p, now)

			if cfg.auto && !plateauReached {
				elapsed := now.Sub(p.start).Seconds()

				forced := cfg.maxTimeToPlateau > 0 && elapsed >= float64(cfg.maxTimeToPlateau)
				converged := common.HasConverged(series, cfg.autoShort, cfg.autoLong, 0.01, int(interval/time.Second)) &&
					elapsed >= float64(cfg.minAutoRun)
				if forced || converged {
					plateauReached = true
					if cfg.onPlateau != nil {
						cfg.onPlateau(elapsed, common.BytesToMbps(p.bytes, elapsed), append([]common.IntervalMetric(nil), series...))
					}
				}
			}
		}
	}
}
