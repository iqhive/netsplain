package client

import (
	"context"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// The sampler reads only its own leg's counters, labels a download series
// with received bytes, and returns as soon as the leg has ended rather than
// waiting for the context.
func TestRunRateSamplerPerDirection(t *testing.T) {
	stats := &tcpRunStats{}
	start := time.Now()
	stats.started(common.DirectionDownload, start)
	stats.add(common.DirectionDownload, 125_000, true)
	stats.add(common.DirectionDownload, 125_000, true)

	upCtx, upCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer upCancel()
	if got := runRateSampler(upCtx, stats, common.DirectionUpload, samplerConfig{interval: 50 * time.Millisecond}); len(got) != 0 {
		t.Fatalf("upload sampler produced %d intervals for a leg that never started", len(got))
	}

	stats.stopped(common.DirectionDownload, start.Add(100*time.Millisecond))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := runRateSampler(ctx, stats, common.DirectionDownload, samplerConfig{interval: 50 * time.Millisecond})
	if ctx.Err() != nil {
		t.Fatal("sampler waited for the context instead of returning when the leg ended")
	}
	if len(got) != 1 {
		t.Fatalf("got %d intervals, want the single closing interval", len(got))
	}
	m := got[0]
	if m.BytesReceived != 250_000 || m.PacketsReceived != 2 {
		t.Fatalf("download interval counts: %+v", m)
	}
	if m.BytesSent != 0 || m.PacketsSent != 0 {
		t.Fatalf("download interval carries upload fields: %+v", m)
	}
	if want := common.BytesToMbps(250_000, 0.1); !near(m.Throughput, want) {
		t.Fatalf("Throughput = %v, want %v over the leg's own window", m.Throughput, want)
	}
	if !m.Timestamp.Equal(start.Add(100 * time.Millisecond)) {
		t.Fatalf("closing interval stamped %v, want the moment the leg ended", m.Timestamp)
	}
}

// Exclude a short tail after the last complete interval from minimum
// throughput.
func TestRunRateSamplerDropsShortTail(t *testing.T) {
	stats := &tcpRunStats{}
	start := time.Now()
	stats.started(common.DirectionUpload, start)
	stats.add(common.DirectionUpload, 1_000, true)
	stats.stopped(common.DirectionUpload, start.Add(10*time.Millisecond))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got := runRateSampler(ctx, stats, common.DirectionUpload, samplerConfig{interval: 50 * time.Millisecond}); len(got) != 0 {
		t.Fatalf("a 10 ms tail produced %d intervals with a 50 ms period", len(got))
	}
}

// In auto mode a forced plateau reports once, with the series so far, and
// sampling carries on until the caller's delayed stop cancels the context.
func TestRunRateSamplerForcedPlateau(t *testing.T) {
	stats := &tcpRunStats{}
	stats.started(common.DirectionUpload, time.Now().Add(-2*time.Second))
	stats.add(common.DirectionUpload, 1_000_000, true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	cfg := samplerConfig{
		interval:         10 * time.Millisecond,
		auto:             true,
		maxTimeToPlateau: 1,
		onPlateau: func(elapsed, rate float64, intervals []common.IntervalMetric) {
			calls++
			if elapsed < 1 || rate <= 0 || len(intervals) == 0 {
				t.Errorf("plateau reported with elapsed %v rate %v and %d intervals", elapsed, rate, len(intervals))
			}
			time.AfterFunc(200*time.Millisecond, cancel)
		},
	}
	got := runRateSampler(ctx, stats, common.DirectionUpload, cfg)
	if calls != 1 {
		t.Fatalf("onPlateau called %d times, want exactly once", calls)
	}
	if len(got) < 2 {
		t.Fatalf("sampling stopped at the plateau: %d intervals", len(got))
	}
	for _, m := range got {
		if m.BytesReceived != 0 || m.PacketsReceived != 0 {
			t.Fatalf("upload interval carries download fields: %+v", m)
		}
	}
}
