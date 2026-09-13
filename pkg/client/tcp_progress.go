package client

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// tcpProgressInterval is how often a TCP run reports while a leg is moving
// data: the cadence the UDP and QUIC tests report at.
const tcpProgressInterval = 100 * time.Millisecond

// tcpRateWindow is the span a "running" report's CurrentRate covers. TCP
// ramps up through slow start (and a fresh socket buffer swallows a burst
// before the first ACKs return), so the average since the leg began lags
// well behind what the link is doing for much of a short test; the rate
// over the last second follows the link while smoothing tick-to-tick
// jitter such as a write that blocked across a tick.
const tcpRateWindow = time.Second

// tcpRateSample is a leg's cumulative byte count at one report.
type tcpRateSample struct {
	at    time.Time
	bytes int64
}

// tcpRateMeter turns a leg's cumulative byte count, sampled once per
// report, into the rate over roughly the last tcpRateWindow.
type tcpRateMeter struct {
	samples []tcpRateSample
}

// rate records bytes (the leg's running total) at now and returns the rate
// in Mbps since the newest sample that is at least tcpRateWindow old. The
// series is anchored at the leg's start with zero bytes, so until the leg
// is a window old the rate is the cumulative average rather than one
// jittery tick.
func (m *tcpRateMeter) rate(start, now time.Time, bytes int64) float64 {
	if len(m.samples) == 0 {
		m.samples = append(m.samples, tcpRateSample{at: start})
	}
	m.samples = append(m.samples, tcpRateSample{at: now, bytes: bytes})
	cutoff := now.Add(-tcpRateWindow)
	for len(m.samples) > 1 && !m.samples[1].at.After(cutoff) {
		m.samples = m.samples[1:]
	}
	anchor := m.samples[0]
	return common.BytesToMbps(bytes-anchor.bytes, now.Sub(anchor.at).Seconds())
}

// legPercent is the time-based completion of a leg asked to last seconds,
// clamped to 100. A leg with no fixed length reports 0 until it finishes.
func legPercent(elapsed float64, seconds int) float64 {
	if seconds <= 0 || elapsed <= 0 {
		return 0
	}
	if pct := elapsed / float64(seconds) * 100; pct < 100 {
		return pct
	}
	return 100
}

// tcpProgress reports the live progress of one TCP run, all of its
// parallel streams and both legs, to the caller's ProgressCallback. It
// reads the run's shared tcpRunStats rather than any one stream's
// counters, so --parallel N reports the total. Every report comes from one
// goroutine, or from finish or stop after that goroutine has been joined,
// so the callback is never entered concurrently and never after the run
// returns.
//
// Each leg reports "connecting" at 0 %, "running" every
// tcpProgressInterval once data moves, and "finishing" at 100 % when it is
// over; the download leg carries DirectionDownload and restarts at 0 %. The
// upload leg is over when every stream has called uploadFinished, which the
// streams do at different times: a stream already receiving its download
// while a sibling still sends is counted from the download's own start
// once the upload leg closes. Any stream's failure fails the whole run, so
// a stream whose upload failed never calls it; it calls streamFailed
// instead, which ends the open leg with one "failed" report rather than
// presenting a failed leg as finished.
//
// A nil *tcpProgress (no callback) is valid and does nothing, so the
// stream code calls it unconditionally.
type tcpProgress struct {
	cb       common.ProgressCallback
	stats    *tcpRunStats
	testType common.TestType
	size     common.TestSize
	upSecs   int
	downSecs int
	bidir    bool

	// uploadsLeft counts the streams that have not yet called
	// uploadFinished; the call that takes it to zero closes uploadsDone.
	uploadsLeft atomic.Int32
	uploadsDone chan struct{}

	// failed is closed by the first streamFailed call. The Fast Open paths
	// do not abort a failed stream's siblings, so the survivors can go on
	// for the rest of the upload and the whole download before the run
	// returns its error; without a report of the failure, the line sat on
	// its last upload frame all that time while no tick was due.
	failed   chan struct{}
	failOnce sync.Once

	quit     chan struct{}
	done     chan struct{}
	haltOnce sync.Once

	// leg is the leg being reported, "" once every leg is closed, and
	// meter its rate history. Both belong to the reporter goroutine while
	// it runs and to finish and stop once it has been joined.
	leg   common.Direction
	meter tcpRateMeter
}

// startTCPProgress emits the upload leg's "connecting" report and starts
// the reporter for a run of testReq.Parallel streams sharing stats.
// testType is the label the reports carry: what the user is running, which
// for a Fast Open run is not the plain TCP type testReq holds. It returns
// nil when cb is nil.
func startTCPProgress(cb common.ProgressCallback, stats *tcpRunStats, testType common.TestType, testReq *common.TestRequest) *tcpProgress {
	if cb == nil {
		return nil
	}
	p := &tcpProgress{
		cb:          cb,
		stats:       stats,
		testType:    testType,
		size:        testReq.Size,
		upSecs:      testReq.Duration,
		downSecs:    testReq.DownloadDurationSeconds(),
		bidir:       !testReq.OneWay,
		uploadsDone: make(chan struct{}),
		failed:      make(chan struct{}),
		quit:        make(chan struct{}),
		done:        make(chan struct{}),
		leg:         common.DirectionUpload,
	}
	streams := testReq.Parallel
	if streams < 1 {
		streams = 1
	}
	p.uploadsLeft.Store(int32(streams))

	p.report(common.DirectionUpload, "connecting", 0, 0, 0, 0)
	go p.run()
	return p
}

// uploadFinished is called once by every stream whose upload completed (a
// write stall included: it still yields a result); the last call closes
// the upload leg.
func (p *tcpProgress) uploadFinished() {
	if p == nil {
		return
	}
	if p.uploadsLeft.Add(-1) == 0 {
		close(p.uploadsDone)
	}
}

// streamFailed is called by a stream that failed, which fails the run; the
// reporter answers the first call with the open leg's "failed" report and
// reports nothing more. Safe from any goroutine and more than once (the
// plain path's aborted siblings fail too).
func (p *tcpProgress) streamFailed() {
	if p == nil {
		return
	}
	p.failOnce.Do(func() { close(p.failed) })
}

func (p *tcpProgress) run() {
	defer close(p.done)
	ticker := time.NewTicker(tcpProgressInterval)
	defer ticker.Stop()
	uploadsDone, failed := p.uploadsDone, p.failed
	for {
		select {
		case <-p.quit:
			return
		case <-uploadsDone:

			uploadsDone = nil
			p.closeUpload()
		case <-failed:
			failed = nil
			p.reportFailed()
		case <-ticker.C:

			p.tick()
		}
	}
}

// tick emits the current leg's "running" report. Nothing is reported while
// the leg is still connecting (no stream has moved data yet) or while no
// stream is in it after one has ended (its finishing report is due).
func (p *tcpProgress) tick() {
	if p.leg == "" {
		return
	}
	c := p.stats.snapshot(p.leg)
	if c.start.IsZero() || (c.active == 0 && !c.end.IsZero()) {
		return
	}

	now := time.Now()
	elapsed := now.Sub(c.start).Seconds()
	p.report(p.leg, "running", legPercent(elapsed, p.legSeconds(p.leg)), elapsed, p.meter.rate(c.start, now, c.bytes), c.bytes)
}

// legSeconds is how long leg d was asked to last.
func (p *tcpProgress) legSeconds(d common.Direction) int {
	if d == common.DirectionDownload {
		return p.downSecs
	}
	return p.upSecs
}

// legWindow is how long the leg described by c has moved data: from its
// first stream's start to its last stream's end, or to now while a stream
// is still in it. A leg that never started has moved data for no time.
func legWindow(c tcpPhaseCounters, now time.Time) float64 {
	if c.start.IsZero() {
		return 0
	}
	end := c.end
	if c.active > 0 || end.IsZero() {
		end = now
	}
	return end.Sub(c.start).Seconds()
}

// closeUpload ends the upload leg with its "finishing" report and, on a
// bidirectional run, opens the download leg with its "connecting" report
// at 0 %. It does nothing once the upload leg is closed.
func (p *tcpProgress) closeUpload() {
	if p.leg != common.DirectionUpload {
		return
	}
	p.reportFinishing(common.DirectionUpload)
	if !p.bidir {
		p.leg = ""
		return
	}
	p.leg = common.DirectionDownload
	p.meter = tcpRateMeter{}
	p.report(common.DirectionDownload, "connecting", 0, 0, 0, 0)
}

// reportFinishing closes leg d at 100 % with its totals; the rate is the
// leg's mean over the window it actually moved data, the figure the
// "running" reports converge on.
func (p *tcpProgress) reportFinishing(d common.Direction) {
	c := p.stats.snapshot(d)
	elapsed := legWindow(c, time.Now())
	p.report(d, "finishing", 100, elapsed, common.BytesToMbps(c.bytes, elapsed), c.bytes)
}

// reportFailed ends the open leg with a "failed" report carrying how far it
// got, and closes it so neither a tick nor finish reports it again. The
// rate is left out: the leg's figures are not a result. It does nothing
// once every leg is closed, so a run that finished never reports failed.
func (p *tcpProgress) reportFailed() {
	if p.leg == "" {
		return
	}
	c := p.stats.snapshot(p.leg)
	elapsed := legWindow(c, time.Now())
	p.report(p.leg, "failed", legPercent(elapsed, p.legSeconds(p.leg)), elapsed, 0, c.bytes)
	p.leg = ""
}

// report sends one TestProgress for leg d. Upload reports leave Direction
// empty, as they always have (the CLI and TUI stamp the upload leg of a
// bidirectional run themselves); download reports carry DirectionDownload
// and count received bytes, so they are never read as bytes sent. TCP's
// units are whole chunks and frames, not packets, so no packet count is
// reported.
func (p *tcpProgress) report(d common.Direction, status string, progress, elapsed, rate float64, bytes int64) {
	tp := common.TestProgress{
		TestType:    p.testType,
		TestSize:    p.size,
		Progress:    progress,
		ElapsedTime: elapsed,
		CurrentRate: rate,
		Status:      status,
	}
	switch {
	case d == common.DirectionDownload:
		tp.Direction = common.DirectionDownload
		tp.BytesReceived = bytes

	default:
		tp.BytesSent = bytes
	}
	p.cb(tp)
}

// halt stops the reporter goroutine and waits for it to exit.
func (p *tcpProgress) halt() {
	p.haltOnce.Do(func() {
		close(p.quit)
		<-p.done
	})
}

// finish is called once every stream of a run that produced a result has
// returned. It stops the reporter and closes each leg not yet closed with
// its "finishing" report, so every leg ends on one even when the run was
// shorter than a tick or the upload ended early on an auto-mode plateau
// and the reporter had not yet seen it. Calling it again does nothing.
func (p *tcpProgress) finish() {
	if p == nil {
		return
	}
	p.halt()
	p.closeUpload()
	if p.leg == common.DirectionDownload {
		p.reportFinishing(common.DirectionDownload)
		p.leg = ""
	}
}

// stop stops the reporter without closing its legs with a finishing
// report, for a run that fails: none of its legs finished. A stream failure
// the reporter had not picked up before it was stopped (the plain path
// aborts the siblings, so its run can return within a tick of the failure)
// is reported here, once the reporter has been joined and before the run
// returns. It is safe after finish and more than once.
func (p *tcpProgress) stop() {
	if p == nil {
		return
	}
	p.halt()
	select {
	case <-p.failed:
		p.reportFailed()
	default:
	}
}
