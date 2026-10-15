package client

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// quicDownloadOutcome is what the client measured on the download leg of a
// QUIC test. The receive window runs from the first frame header to the end
// frame; the bytes are payload only, so they compare with the server's count.
type quicDownloadOutcome struct {
	bytesReceived int64
	frames        int64
	recvStart     time.Time
	recvEnd       time.Time
	firstByte     time.Time
}

// quicDownloadRates is the counter pair the download sampler reads: the
// frame loop advances it under mu as payload arrives, the sampler turns the
// deltas into the leg's interval series.
type quicDownloadRates struct {
	mu     sync.Mutex
	bytes  int64
	frames int64
}

// runQUICDownloadLeg runs the server->client leg of a QUIC test on the same
// stream, right after the upload result frame has been consumed from br (the
// upload's ack reader has returned by then, so this is the only reader). The
// client acks every server frame with an echo of its send timestamp, writes
// its own result frame after the server's end frame, which is the ordered
// barrier the server waits on before it reports its round-trip statistics,
// and returns the Download object built from the client's receive window and
// the server's sender-side figures, or the error that becomes DownloadError.
// The upload figures are never touched by a download failure. A leg whose
// context is already cancelled is skipped and reports the cause.
// progressCallback may be nil; run labels the leg and supplies its hooks.
func runQUICDownloadLeg(ctx context.Context, stream quicStream, br *bufio.Reader, testReq *common.TestRequest, progressCallback common.ProgressCallback, run quicRun) (*common.TestResult, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	phaseStart := time.Now()
	run.started(common.DirectionDownload)
	dlSeconds := testReq.DownloadDurationSeconds()

	stop := context.AfterFunc(ctx, func() {
		_ = stream.SetReadDeadline(time.Now())
		_ = stream.SetWriteDeadline(time.Now())
	})
	defer stop()

	armRead := func(deadline time.Time) {
		_ = stream.SetReadDeadline(deadline)
		if ctx.Err() != nil {
			_ = stream.SetReadDeadline(time.Now())
		}
	}
	armRead(phaseStart.Add(time.Duration(dlSeconds)*time.Second + quicAckTimeout))

	var rates quicDownloadRates
	stopSampler := runQUICDownloadSampler(&rates, phaseStart, effectiveMonitoringInterval(testReq))

	defer stopSampler()

	var report func(status string, progress, elapsed float64, bytes, frames int64)
	if progressCallback != nil {
		report = func(status string, progress, elapsed float64, bytes, frames int64) {
			progressCallback(common.TestProgress{
				TestType:        run.testType,
				TestSize:        testReq.Size,
				Direction:       common.DirectionDownload,
				Progress:        progress,
				ElapsedTime:     elapsed,
				CurrentRate:     common.BytesToMbps(bytes, elapsed),
				BytesReceived:   bytes,
				PacketsReceived: frames,
				Status:          status,
			})
		}
		report("connecting", 0, 0, 0, 0)
	}

	var out quicDownloadOutcome
	fail := func(err error) (*common.TestResult, error) {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, err
	}
	readErr := func(err error) error {
		return quicDownloadReadError(err, out.bytesReceived, time.Since(phaseStart), dlSeconds)
	}

	hdr := make([]byte, common.FrameHeaderLen)
	ack := make([]byte, common.QUICAckLen)
	lastProgress := phaseStart
	for {
		f, err := common.ReadFrameHeader(br, hdr)
		if err != nil {
			return fail(readErr(err))
		}
		now := time.Now()
		if f.IsResult {
			return fail(errors.New("download: result frame arrived before the end frame"))
		}
		if f.Flags&common.FrameFlagEnd != 0 && f.Flags&common.FrameFlagRefused != 0 {
			return fail(errDownloadRefused)
		}
		if out.recvStart.IsZero() {
			out.recvStart, out.firstByte = now, now
		}
		if f.Flags&common.FrameFlagEnd != 0 {
			out.recvEnd = now
			break
		}
		if f.Length > common.MaxFrameBytes {
			return fail(fmt.Errorf("download: frame of %d bytes exceeds the %d byte limit", f.Length, common.MaxFrameBytes))
		}

		err = common.CopyCounted(br, int64(f.Length), func(n int) {
			out.bytesReceived += int64(n)
			rates.mu.Lock()
			rates.bytes += int64(n)
			rates.mu.Unlock()
			if report != nil && time.Since(lastProgress) >= 100*time.Millisecond {
				elapsed := time.Since(phaseStart).Seconds()
				progress := 0.0
				if dlSeconds > 0 {
					progress = elapsed / float64(dlSeconds) * 100
					if progress > 100 {
						progress = 100
					}
				}
				report("running", progress, elapsed, out.bytesReceived, out.frames)
				lastProgress = time.Now()
			}
		})
		if err != nil {
			return fail(readErr(err))
		}
		out.frames++
		rates.mu.Lock()
		rates.frames++
		rates.mu.Unlock()

		binary.BigEndian.PutUint64(ack[0:8], uint64(time.Now().UnixNano()))
		binary.BigEndian.PutUint64(ack[8:16], f.Timestamp)
		_ = stream.SetWriteDeadline(time.Now().Add(quicAckTimeout))
		if _, err := stream.Write(ack); err != nil {
			return fail(fmt.Errorf("download: failed to send ack: %w", err))
		}
	}
	series := stopSampler()

	window := out.recvEnd.Sub(out.recvStart).Seconds()
	if report != nil {
		report("finishing", 100, window, out.bytesReceived, out.frames)
	}

	clientResult := common.TestResult{
		Type:            run.testType,
		Size:            testReq.Size,
		Direction:       common.DirectionDownload,
		StartTime:       out.recvStart,
		EndTime:         out.recvEnd,
		Duration:        window,
		BytesReceived:   out.bytesReceived,
		PacketsReceived: out.frames,
		TimeToFirstByte: out.firstByte.Sub(phaseStart).Seconds() * 1000,
	}
	_ = stream.SetWriteDeadline(time.Now().Add(quicAckTimeout))
	if err := common.WriteResultFrame(stream, &clientResult); err != nil {
		return fail(fmt.Errorf("download: failed to send the result frame: %w", err))
	}
	run.ending(common.DirectionDownload)

	armRead(time.Now().Add(quicAckTimeout))
	f, err := common.ReadFrameHeader(br, hdr)
	if err != nil {
		return fail(readErr(err))
	}
	if !f.IsResult {
		return fail(errors.New("download: no result frame after the end frame"))
	}
	srv, err := common.ReadResultFrameBody(br, f.ResultLen)
	if err != nil {
		return fail(fmt.Errorf("download: %w", err))
	}

	down := clientResult
	down.IntervalMetrics = series

	down.BytesSent = srv.BytesSent
	down.PacketsSent = srv.PacketsSent
	down.RequestSize = srv.RequestSize
	down.Aborted = srv.Aborted
	down.MinLatency, down.MeanLatency, down.MedianLatency, down.MaxLatency = srv.MinLatency, srv.MeanLatency, srv.MedianLatency, srv.MaxLatency
	down.MinJitter, down.MeanJitter, down.MedianJitter, down.MaxJitter = srv.MinJitter, srv.MeanJitter, srv.MedianJitter, srv.MaxJitter
	down.JitterP95, down.JitterP99 = srv.JitterP95, srv.JitterP99

	down.CongestionControl = quicDownloadCongestion(run.module, srv)
	down.MPQUIC = srv.MPQUIC

	down.CapturePressure = srv.CapturePressure

	mean := common.BytesToMbps(out.bytesReceived, window)
	down.MeanThroughput = mean
	switch {
	case len(series) > 0:
		minThroughput, _, maxThroughput, _, _, _ := common.CalculateIntervalStatistics(series)
		down.MinThroughput = minThroughput
		down.MaxThroughput = maxThroughput
		down.MedianThroughput = medianIntervalThroughput(series)

	default:
		down.MinThroughput = mean
		down.MedianThroughput = mean
		down.MaxThroughput = mean
	}
	run.done(common.DirectionDownload, &down)
	return &down, nil
}

// runQUICDownloadSampler samples rates every interval from start and returns
// a function that stops the sampler and hands back the series. The closing
// partial interval is kept when it spans at least half an interval, so a
// short leg still yields a sample; download intervals carry received
// counters only.
func runQUICDownloadSampler(rates *quicDownloadRates, start time.Time, interval time.Duration) func() []common.IntervalMetric {
	done := make(chan struct{})
	var wg sync.WaitGroup
	var series []common.IntervalMetric

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		last := start
		var lastBytes, lastFrames int64
		sample := func(now time.Time, minSpan time.Duration) {
			span := now.Sub(last)
			if span < minSpan || span <= 0 {
				return
			}
			rates.mu.Lock()
			bytes, frames := rates.bytes, rates.frames
			rates.mu.Unlock()
			series = append(series, common.IntervalMetric{
				Timestamp:       now,
				Throughput:      common.BytesToMbps(bytes-lastBytes, span.Seconds()),
				BytesReceived:   bytes - lastBytes,
				PacketsReceived: frames - lastFrames,
			})
			last, lastBytes, lastFrames = now, bytes, frames
		}
		for {
			select {
			case <-done:
				sample(time.Now(), interval/2)
				return
			case now := <-ticker.C:
				sample(now, 0)
			}
		}
	}()

	var once sync.Once
	return func() []common.IntervalMetric {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
		return series
	}
}

// quicDownloadReadError names why a download read failed in terms an
// operator can act on. The leg has one absolute bound (the requested length
// plus the ack timeout), so a deadline means the server ran past it; a clean
// or torn end of stream means the server closed the leg without its trailer.
func quicDownloadReadError(err error, bytes int64, elapsed time.Duration, durationSec int) error {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		limit := time.Duration(durationSec)*time.Second + quicAckTimeout
		return fmt.Errorf("download did not finish within %v (%d bytes received after %v)", limit, bytes, elapsed.Round(time.Millisecond))
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("download: stream closed by server after %d bytes: %w", bytes, err)
	default:
		return fmt.Errorf("download: %w", err)
	}
}
