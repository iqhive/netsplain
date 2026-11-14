package client

import (
	"bufio"
	"net"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// progressRecorder is a ProgressCallback that keeps every report and fails
// the test when the callback is entered concurrently or after the run it
// belongs to has returned.
type progressRecorder struct {
	t        *testing.T
	mu       sync.Mutex
	reports  []common.TestProgress
	inFlight atomic.Int32
	returned atomic.Bool
}

func newProgressRecorder(t *testing.T) *progressRecorder {
	return &progressRecorder{t: t}
}

func (r *progressRecorder) callback(p common.TestProgress) {
	if r.inFlight.Add(1) > 1 {
		r.t.Errorf("progress callback entered concurrently: %+v", p)
	}
	defer r.inFlight.Add(-1)
	if r.returned.Load() {
		r.t.Errorf("progress callback invoked after the run returned: %+v", p)
	}

	time.Sleep(time.Millisecond)
	r.mu.Lock()
	r.reports = append(r.reports, p)
	r.mu.Unlock()
}

// runReturned marks the run as over and waits several report intervals, so
// a reporter goroutine that outlived the run would be caught reporting.
func (r *progressRecorder) runReturned() {
	r.returned.Store(true)
	time.Sleep(4 * tcpProgressInterval)
}

func (r *progressRecorder) all() []common.TestProgress {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]common.TestProgress(nil), r.reports...)
}

// splitLegs returns the upload and download reports, failing the test when
// an upload report follows a download one: the legs are reported in turn.
func splitLegs(t *testing.T, reports []common.TestProgress) (up, down []common.TestProgress) {
	t.Helper()
	for _, p := range reports {
		if p.Direction == common.DirectionDownload {
			down = append(down, p)
			continue
		}
		if len(down) > 0 {
			t.Fatalf("upload report %+v after the download leg began", p)
		}
		up = append(up, p)
	}
	return up, down
}

// checkLeg asserts one leg's shape: a single "connecting" at 0 %, then only
// "running" reports with non-decreasing progress and bytes, then a single
// "finishing" at 100 %. It returns the finishing report.
func checkLeg(t *testing.T, name string, leg []common.TestProgress, wantType common.TestType) common.TestProgress {
	t.Helper()
	if len(leg) < 2 {
		t.Fatalf("%s leg has %d reports, want at least connecting and finishing: %+v", name, len(leg), leg)
	}
	bytesOf := func(p common.TestProgress) int64 { return p.BytesSent + p.BytesReceived }
	first, last := leg[0], leg[len(leg)-1]
	if first.Status != "connecting" || first.Progress != 0 || bytesOf(first) != 0 {
		t.Fatalf("%s leg starts with %+v, want connecting at 0%%", name, first)
	}
	if last.Status != "finishing" || last.Progress != 100 {
		t.Fatalf("%s leg ends with %+v, want finishing at 100%%", name, last)
	}
	for i, p := range leg {
		if p.TestType != wantType {
			t.Fatalf("%s report %d TestType = %q, want %q", name, i, p.TestType, wantType)
		}
		if i == 0 || i == len(leg)-1 {
			continue
		}
		if p.Status != "running" {
			t.Fatalf("%s report %d has status %q between connecting and finishing", name, i, p.Status)
		}
		prev := leg[i-1]
		if p.Progress < prev.Progress || bytesOf(p) < bytesOf(prev) {
			t.Fatalf("%s report %d went backwards: %+v after %+v", name, i, p, prev)
		}
		if p.Progress > 100 {
			t.Fatalf("%s report %d Progress = %v", name, i, p.Progress)
		}
	}
	return last
}

// running returns the leg's "running" reports.
func running(leg []common.TestProgress) []common.TestProgress {
	var out []common.TestProgress
	for _, p := range leg {
		if p.Status == "running" {
			out = append(out, p)
		}
	}
	return out
}

// The windowed rate follows a ramp: once the leg is a window old it reports
// the last second, not the cumulative average dragged down by the start.
func TestTCPRateMeterWindow(t *testing.T) {
	var m tcpRateMeter
	start := time.Unix(1000, 0)
	var bytes int64
	var got float64
	for i := 1; i <= 20; i++ {
		now := start.Add(time.Duration(i) * 100 * time.Millisecond)
		switch {
		case i <= 10:
			bytes += 12_500

		default:
			bytes += 112_500
		}
		got = m.rate(start, now, bytes)
		if i == 5 && !near(got, 1) {
			t.Fatalf("rate at 0.5s = %v, want the cumulative 1 Mbps before a window has passed", got)
		}
	}
	if !near(got, 9) {
		t.Fatalf("rate at 2s = %v, want 9 Mbps over the last second (cumulative would be 5)", got)
	}
	if len(m.samples) > 12 {
		t.Fatalf("meter kept %d samples; it should keep only about one window", len(m.samples))
	}
}

func TestLegPercent(t *testing.T) {
	for _, tc := range []struct {
		elapsed float64
		seconds int
		want    float64
	}{
		{0.5, 1, 50},
		{2, 1, 100},
		{1, 0, 0},
		{-1, 5, 0},
		{0, 5, 0},
	} {
		if got := legPercent(tc.elapsed, tc.seconds); !near(got, tc.want) {
			t.Errorf("legPercent(%v, %d) = %v, want %v", tc.elapsed, tc.seconds, got, tc.want)
		}
	}
}

// A nil reporter (no callback) is a no-op on every method, so the stream
// code calls it unconditionally.
func TestTCPProgressNilIsNoOp(t *testing.T) {
	req := &common.TestRequest{Size: common.SmallTest, Duration: 1, Parallel: 1}
	p := startTCPProgress(nil, &tcpRunStats{}, common.TCPTest, req)
	if p != nil {
		t.Fatal("startTCPProgress with no callback returned a reporter")
	}
	p.uploadFinished()
	p.streamFailed()
	p.finish()
	p.stop()
}

// Driven directly: the reporter totals every stream's bytes, closes the
// upload leg only when the last stream's upload is over, restarts the
// download leg at 0 % with DirectionDownload, and reports nothing once
// finish has returned.
func TestTCPProgressReporterLegs(t *testing.T) {
	rec := newProgressRecorder(t)
	stats := &tcpRunStats{}
	req := &common.TestRequest{Size: common.MediumTest, Duration: 1, Parallel: 2}
	p := startTCPProgress(rec.callback, stats, common.TCPTest, req)

	start := time.Now()
	stats.started(common.DirectionUpload, start)
	stats.started(common.DirectionUpload, start)
	for time.Since(start) < 300*time.Millisecond {
		stats.add(common.DirectionUpload, 1000, true)
		stats.add(common.DirectionUpload, 1000, true)
		time.Sleep(10 * time.Millisecond)
	}
	upBytes := stats.snapshot(common.DirectionUpload).bytes
	stats.stopped(common.DirectionUpload, time.Now())
	p.uploadFinished()

	time.Sleep(3 * tcpProgressInterval)
	for _, r := range rec.all() {
		if r.Status == "finishing" {
			t.Fatal("upload leg closed before every stream's upload was over")
		}
	}
	stats.stopped(common.DirectionUpload, time.Now())
	p.uploadFinished()

	deadline := time.Now().Add(2 * time.Second)
	for {
		reps := rec.all()
		if last := reps[len(reps)-1]; last.Direction == common.DirectionDownload && last.Status == "connecting" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("download leg never opened: %+v", reps)
		}
		time.Sleep(10 * time.Millisecond)
	}

	dlStart := time.Now()
	stats.started(common.DirectionDownload, dlStart)
	for time.Since(dlStart) < 300*time.Millisecond {
		stats.add(common.DirectionDownload, 5000, true)
		time.Sleep(10 * time.Millisecond)
	}
	downBytes := stats.snapshot(common.DirectionDownload).bytes
	stats.stopped(common.DirectionDownload, time.Now())
	p.finish()
	p.finish()
	p.stop()
	rec.runReturned()

	up, down := splitLegs(t, rec.all())
	upEnd := checkLeg(t, "upload", up, common.TCPTest)
	downEnd := checkLeg(t, "download", down, common.TCPTest)
	if upEnd.BytesSent != upBytes || upEnd.BytesReceived != 0 || upEnd.Direction != "" {
		t.Fatalf("upload finishing = %+v, want BytesSent %d from both streams and no direction", upEnd, upBytes)
	}
	if downEnd.BytesReceived != downBytes || downEnd.BytesSent != 0 {
		t.Fatalf("download finishing = %+v, want BytesReceived %d", downEnd, downBytes)
	}
	if len(running(up)) == 0 || len(running(down)) == 0 {
		t.Fatalf("no running reports: upload %+v download %+v", up, down)
	}
	for _, r := range append(running(up), running(down)...) {
		if r.CurrentRate <= 0 {
			t.Fatalf("running report without a rate: %+v", r)
		}
	}
	if upEnd.CurrentRate <= 0 || downEnd.CurrentRate <= 0 {
		t.Fatalf("finishing reports carry no leg rate: %+v %+v", upEnd, downEnd)
	}
}

// A one-way run has no download leg, and a run that fails ends with a
// "failed" report, never a finishing one.
func TestTCPProgressOneWayAndFailure(t *testing.T) {
	rec := newProgressRecorder(t)
	stats := &tcpRunStats{}
	p := startTCPProgress(rec.callback, stats, common.TCPTest, &common.TestRequest{Size: common.SmallTest, Duration: 1, Parallel: 1, OneWay: true})
	p.uploadFinished()
	p.finish()
	reps := rec.all()
	if len(reps) != 2 || reps[0].Status != "connecting" || reps[1].Status != "finishing" {
		t.Fatalf("one-way reports = %+v, want connecting then finishing", reps)
	}
	for _, r := range reps {
		if r.Direction != "" {
			t.Fatalf("one-way run reported a %q leg", r.Direction)
		}
	}

	rec = newProgressRecorder(t)
	p = startTCPProgress(rec.callback, &tcpRunStats{}, common.TCPTest, &common.TestRequest{Size: common.SmallTest, Duration: 1, Parallel: 2})
	p.streamFailed()
	p.streamFailed()
	p.stop()
	p.stop()
	rec.runReturned()
	reps = rec.all()
	if len(reps) != 2 || reps[0].Status != "connecting" || reps[1].Status != "failed" || reps[1].Direction != "" {
		t.Fatalf("failed run reports = %+v, want connecting then one failed upload report", reps)
	}

	rec = newProgressRecorder(t)
	p = startTCPProgress(rec.callback, &tcpRunStats{}, common.TCPTest, &common.TestRequest{Size: common.SmallTest, Duration: 1, Parallel: 1, OneWay: true})
	p.uploadFinished()
	p.finish()
	p.streamFailed()
	p.stop()
	rec.runReturned()
	for _, r := range rec.all() {
		if r.Status == "failed" {
			t.Fatalf("a finished run reported %+v", r)
		}
	}
}

// When one stream fails while its siblings carry on (the Fast Open paths
// do not abort them), the reporter says so at once rather than sitting on
// its last upload frame until the run returns: one "failed" report for the
// open leg, then nothing, even as the survivors finish their uploads and
// move download data.
func TestTCPProgressStreamFailure(t *testing.T) {
	rec := newProgressRecorder(t)
	stats := &tcpRunStats{}
	p := startTCPProgress(rec.callback, stats, common.TCPFastOpenTest, &common.TestRequest{Size: common.LargeTest, Duration: 2, Parallel: 2})

	start := time.Now()
	stats.started(common.DirectionUpload, start)
	for time.Since(start) < 300*time.Millisecond {
		stats.add(common.DirectionUpload, 1000, true)
		time.Sleep(10 * time.Millisecond)
	}

	p.streamFailed()
	failedBytes := stats.snapshot(common.DirectionUpload).bytes

	waitFor := func(what string, ok func([]common.TestProgress) bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !ok(rec.all()) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v", what, rec.all())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor("no failed report while the surviving stream ran", func(reps []common.TestProgress) bool {
		return reps[len(reps)-1].Status == "failed"
	})

	for i := 0; i < 20; i++ {
		stats.add(common.DirectionUpload, 1000, true)
		time.Sleep(5 * time.Millisecond)
	}
	stats.stopped(common.DirectionUpload, time.Now())
	p.uploadFinished()
	dl := time.Now()
	stats.started(common.DirectionDownload, dl)
	for time.Since(dl) < 3*tcpProgressInterval {
		stats.add(common.DirectionDownload, 5000, true)
		time.Sleep(10 * time.Millisecond)
	}
	stats.stopped(common.DirectionDownload, time.Now())
	p.stop()
	rec.runReturned()

	reps := rec.all()
	var failed []common.TestProgress
	for i, r := range reps {
		switch {
		case r.Status == "failed":
			failed = append(failed, r)
		case len(failed) > 0:
			t.Fatalf("report %d after the failure: %+v", i, r)
		case r.Status == "finishing" || r.Direction == common.DirectionDownload:
			t.Fatalf("a failed run reported %+v", r)
		}
	}
	if len(failed) != 1 {
		t.Fatalf("%d failed reports, want 1: %+v", len(failed), reps)
	}
	f := failed[0]
	if f.Direction != "" || f.TestType != common.TCPFastOpenTest || f.BytesSent < failedBytes || f.CurrentRate != 0 || f.ElapsedTime < 0.3 || f.Progress <= 0 || f.Progress >= 100 {
		t.Fatalf("failed report = %+v, want the upload leg's progress so far (%d+ bytes, no rate)", f, failedBytes)
	}
}

// A blocked progress callback must not distort later timing and rates.
// Timestamp each report when its counters are read, rather than using the
// ticker's scheduled time, which can precede callback completion.
func TestTCPProgressStalledCallbackKeepsTime(t *testing.T) {
	const mbps = 80.0
	stats := &tcpRunStats{}
	start := time.Now()
	type seen struct {
		p    common.TestProgress
		wall float64 // seconds since the leg's start when the report arrived
	}
	var mu sync.Mutex
	var got []seen
	stalled := false
	cb := func(p common.TestProgress) {
		wall := time.Since(start).Seconds()
		mu.Lock()
		got = append(got, seen{p, wall})
		mu.Unlock()
		if p.Status == "running" && !stalled {
			stalled = true
			time.Sleep(500 * time.Millisecond)
		}
	}
	p := startTCPProgress(cb, stats, common.TCPTest, &common.TestRequest{Size: common.LargeTest, Duration: 3, Parallel: 1, OneWay: true})
	stats.started(common.DirectionUpload, start)

	// Feed a steady flow: the counter always holds what mbps would have
	// moved by now.
	var sent int64
	for time.Since(start) < 1700*time.Millisecond {
		want := int64(mbps * 1e6 / 8 * time.Since(start).Seconds())
		stats.add(common.DirectionUpload, want-sent, false)
		sent = want
		time.Sleep(2 * time.Millisecond)
	}
	stats.stopped(common.DirectionUpload, time.Now())
	p.uploadFinished()
	p.finish()
	p.stop()

	mu.Lock()
	defer mu.Unlock()
	checked := 0
	for _, s := range got {
		if s.p.Status != "running" {
			continue
		}

		if lag := s.wall - s.p.ElapsedTime; lag < 0 || lag > 0.15 {
			t.Errorf("report arrived %.3fs into the leg stamped %.3fs: its time does not match its bytes", s.wall, s.p.ElapsedTime)
		}

		if s.p.ElapsedTime >= 0.5 {
			checked++
			if s.p.CurrentRate < 0.8*mbps || s.p.CurrentRate > 1.2*mbps {
				t.Errorf("CurrentRate %.1f Mbps at %.2fs on a steady %.0f Mbps flow", s.p.CurrentRate, s.p.ElapsedTime, mbps)
			}
		}
	}
	if !stalled || checked < 5 {
		t.Fatalf("stalled=%v, only %d running reports past 0.5s: %+v", stalled, checked, got)
	}
}

// End to end on the plain path with two streams: each leg goes
// connecting -> running -> finishing, the totals are the whole run's (not
// stream 0's), the download's rate is both streams' paced rate, and nothing
// is reported after the call returns.
// checkUploadFinishingBytes compares the upload leg's "finishing" bytes,
// which count what the writes returned, with the result's, which count at
// least what the server received. They are equal, except on Windows: a
// write the send window's deadline cancels returns 0 there although part
// of it left, so the result may exceed the progress by one write per
// stream (at most two 64 KiB writes in these tests).
func checkUploadFinishingBytes(t *testing.T, progress, result int64, format string) {
	t.Helper()
	if gap := result - progress; gap != 0 && (runtime.GOOS != "windows" || gap < 0 || gap > 2*64*1024) {
		t.Fatalf(format, progress, result)
	}
}

func TestTCPProgressParallelAggregate(t *testing.T) {
	const rate = 8
	srv := startFakeTCPServer(t, fakeDownloadPaced, rate)
	c := srv.client()
	rec := newProgressRecorder(t)

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.RunTCPTestWithProgress(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 64 * 1024, Parallel: 2, Duration: 2}, rec.callback, nil)
	})
	rec.runReturned()
	if err != nil {
		t.Fatalf("RunTCPTestWithProgress: %v", err)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}

	up, down := splitLegs(t, rec.all())
	upEnd := checkLeg(t, "upload", up, common.TCPTest)
	downEnd := checkLeg(t, "download", down, common.TCPTest)

	checkUploadFinishingBytes(t, upEnd.BytesSent, result.BytesSent, "upload finishing BytesSent = %d, run sent %d over both streams")
	if downEnd.BytesReceived != result.Download.BytesReceived || downEnd.BytesReceived != atomic.LoadInt64(&srv.bytesSent) {
		t.Fatalf("download finishing BytesReceived = %d, run received %d, fake sent %d",
			downEnd.BytesReceived, result.Download.BytesReceived, atomic.LoadInt64(&srv.bytesSent))
	}

	upRunning := running(up)
	if len(upRunning) < 5 {
		t.Fatalf("only %d upload running reports over a 2s leg", len(upRunning))
	}
	for _, r := range upRunning {
		if r.CurrentRate <= 0 {
			t.Fatalf("upload running report without a rate: %+v", r)
		}
	}

	dlRunning := running(down)
	if len(dlRunning) < 5 {
		t.Fatalf("only %d download running reports over a 2s leg", len(dlRunning))
	}
	rates := make([]float64, 0, len(dlRunning))
	for _, r := range dlRunning {
		rates = append(rates, r.CurrentRate)
	}
	sort.Float64s(rates)
	if median := rates[len(rates)/2]; median < 1.4*rate || median > 2.6*rate {
		t.Fatalf("median download CurrentRate = %.1f Mbps, want about %d (two streams at %d)", median, 2*rate, rate)
	}
}

// --one-way over the wire: one upload leg, closed with a finishing report,
// and no download reports.
func TestTCPProgressOneWayRun(t *testing.T) {
	srv := startFakeTCPServer(t, fakeDownloadPaced, 8)
	c := srv.client()
	rec := newProgressRecorder(t)
	runWithTimeout(t, 30*time.Second, func() {
		if _, err := c.RunTCPTestWithProgress(common.TCPTestParams{Size: common.SmallTest, Parallel: 2, Duration: 1, OneWay: true}, rec.callback, nil); err != nil {
			t.Errorf("RunTCPTestWithProgress: %v", err)
		}
	})
	rec.runReturned()
	up, down := splitLegs(t, rec.all())
	checkLeg(t, "upload", up, common.TCPTest)
	if len(down) != 0 {
		t.Fatalf("one-way run reported a download leg: %+v", down)
	}
}

// An auto-mode plateau ends the upload early; its leg must still close with
// a finishing report before the download leg starts.
func TestTCPProgressPlateauFinishesUpload(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	req := common.ConfigToTestRequest("127.0.0.1", c.serverTCPPort, 0, 0, 0, 53, "", false, false, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 64 * 1024, Parallel: 2, Duration: 3, MaxTimeToPlateauSeconds: 1})
	rec := newProgressRecorder(t)
	plateaus := 0
	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.runTCPTestSingleAddress(req, rec.callback, func(common.PlateauInfo) { plateaus++ })
	})
	rec.runReturned()
	if err != nil {
		t.Fatalf("runTCPTestSingleAddress: %v", err)
	}
	if plateaus != 1 || result.Duration > 2.3 {
		t.Fatalf("plateau did not cut the upload short: %d plateaus, upload %.2fs", plateaus, result.Duration)
	}
	up, down := splitLegs(t, rec.all())
	upEnd := checkLeg(t, "upload", up, common.TCPTest)
	checkLeg(t, "download", down, common.TCPTest)
	checkUploadFinishingBytes(t, upEnd.BytesSent, result.BytesSent, "upload finishing BytesSent = %d, run sent %d")
}

// A run that cannot connect reports one "failed" after "connecting", no
// finishing leg, and nothing after it returns.
func TestTCPProgressConnectFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	c := NewClient("127.0.0.1", port, 0, 0, 0, 53, "", false, false, false, false, true, nil)
	rec := newProgressRecorder(t)
	runWithTimeout(t, 30*time.Second, func() {
		if _, err := c.RunTCPTestWithProgress(common.TCPTestParams{Size: common.SmallTest, Parallel: 2, Duration: 1}, rec.callback, nil); err == nil {
			t.Error("a run against a closed port succeeded")
		}
	})
	rec.runReturned()
	reps := rec.all()
	if len(reps) != 2 || reps[0].Status != "connecting" || reps[1].Status != "failed" {
		t.Fatalf("failed run reported %+v, want connecting then failed", reps)
	}
}

// The directly driven Fast Open path must report both legs for every stream
// under its result label. Direct invocation avoids dependence on host Fast
// Open sysctls.
func TestTCPFastOpenProgress(t *testing.T) {
	const rate = 8
	srv := startFakeTCPServer(t, fakeDownloadPaced, rate)
	c := srv.client()
	req := common.ConfigToTestRequest("127.0.0.1", srv.port(), 0, 0, 0, 53, "", false, false, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 2, Duration: 1, UseFastOpen: true})
	rec := newProgressRecorder(t)

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.runTCPFastOpenTestSingleAddress(req, rec.callback)
	})
	rec.runReturned()
	if err != nil {
		t.Fatalf("runTCPFastOpenTestSingleAddress: %v", err)
	}
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	up, down := splitLegs(t, rec.all())
	upEnd := checkLeg(t, "upload", up, common.TCPFastOpenTest)
	downEnd := checkLeg(t, "download", down, common.TCPFastOpenTest)
	checkUploadFinishingBytes(t, upEnd.BytesSent, result.BytesSent, "upload finishing BytesSent = %d, run sent %d over both streams")
	if downEnd.BytesReceived != result.Download.BytesReceived {
		t.Fatalf("download finishing BytesReceived = %d, run received %d", downEnd.BytesReceived, result.Download.BytesReceived)
	}
	if len(running(up)) == 0 || len(running(down)) == 0 {
		t.Fatalf("Fast Open run had no running reports: up %d down %d", len(running(up)), len(running(down)))
	}

	if result.FastOpenDataSent != result.BytesSent || result.Parallel != 2 {
		t.Fatalf("Fast Open aggregate changed: FastOpenDataSent %d BytesSent %d Parallel %d", result.FastOpenDataSent, result.BytesSent, result.Parallel)
	}
}

// On the Fast Open path a failed stream does not stop its siblings, which
// run both legs before the error is returned. The progress reports the
// failure as it happens, not after that wait, and the survivors' download
// is not presented as a leg of a run that will fail.
func TestTCPFastOpenProgressStreamFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := &fakeTCPServer{ln: ln, mode: fakeDownloadPaced, rateMbps: 8, payload: 10000}
	go func() {
		for i := 0; ; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if i > 0 {
				go srv.serve(conn)
				continue
			}
			go func() {
				defer conn.Close()
				_, _ = bufio.NewReader(conn).ReadBytes('\n')
				_, _ = conn.Write([]byte("{\"status\":\"busy\"}\n"))
			}()
		}
	}()

	c := srv.client()
	req := common.ConfigToTestRequest("127.0.0.1", srv.port(), 0, 0, 0, 53, "", false, false, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 2, Duration: 1, UseFastOpen: true})
	var failedAt atomic.Int64
	rec := newProgressRecorder(t)
	cb := func(p common.TestProgress) {
		if p.Status == "failed" {
			failedAt.Store(time.Now().UnixNano())
		}
		rec.callback(p)
	}

	var returnedAt time.Time
	runWithTimeout(t, 30*time.Second, func() {
		if _, err := c.runTCPFastOpenTestSingleAddress(req, cb); err == nil {
			t.Error("a run with a refused stream succeeded")
		}
		returnedAt = time.Now()
	})
	rec.runReturned()

	reps := rec.all()
	last := reps[len(reps)-1]
	if last.Status != "failed" || last.Direction != "" || last.TestType != common.TCPFastOpenTest {
		t.Fatalf("Fast Open run with a refused stream ended with %+v, want a failed upload report", last)
	}
	for _, r := range reps[:len(reps)-1] {
		if r.Status == "finishing" || r.Status == "failed" || r.Direction == common.DirectionDownload {
			t.Fatalf("failed Fast Open run reported %+v before its failure", r)
		}
	}

	if wait := returnedAt.Sub(time.Unix(0, failedAt.Load())); wait < time.Second {
		t.Fatalf("failure reported only %v before the run returned", wait)
	}
}

// The TLS Fast Open path reports under its own label against the real TLS
// listener.
func TestTLSFastOpenProgress(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", true)
	req := common.ConfigToTestRequest("127.0.0.1", c.serverTCPPort, c.serverTLSPort, 0, 0, 53, "", false, true, false, false, true, nil).
		WithTCPParams(common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 1, Duration: 1, UseFastOpen: true, UseTLS: true})
	rec := newProgressRecorder(t)

	var result *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		result, err = c.runTLSFastOpenTestSingleAddress(req, rec.callback)
	})
	rec.runReturned()
	if err != nil {
		t.Fatalf("runTLSFastOpenTestSingleAddress: %v", err)
	}
	up, down := splitLegs(t, rec.all())
	upEnd := checkLeg(t, "upload", up, common.TLSFastOpenTest)
	checkUploadFinishingBytes(t, upEnd.BytesSent, result.BytesSent, "upload finishing BytesSent = %d, run sent %d")
	if result.Download == nil {
		t.Fatalf("no download leg: DownloadError=%q", result.DownloadError)
	}
	downEnd := checkLeg(t, "download", down, common.TLSFastOpenTest)
	if downEnd.BytesReceived != result.Download.BytesReceived {
		t.Fatalf("download finishing BytesReceived = %d, run received %d", downEnd.BytesReceived, result.Download.BytesReceived)
	}
}
