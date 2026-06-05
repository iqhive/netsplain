package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// errDownloadRefused is the download leg's outcome when the server declined
// it because its download slots were full; the upload figures stand.
var errDownloadRefused = errors.New("download refused by server (busy)")

// errSiblingDownloadFailed is the cancellation cause that cuts the other
// streams' downloads once one stream's download has failed: the download
// aggregate is only reported when every stream's leg succeeded, so the rest
// would load the link for nothing.
var errSiblingDownloadFailed = errors.New("aborted: another parallel stream's download failed")

// tcpDownloadGrace is added to the requested download length for the
// absolute bound on the leg, mirroring resultDeadline's grace on the upload.
const tcpDownloadGrace = 15 * time.Second

// tcpStreamResult is what one stream of a TCP run reports: the upload leg,
// and the download leg or the reason it has none. A download failure after
// a good upload result never fails the stream, because the upload was
// measured and is worth reporting on its own.
type tcpStreamResult struct {
	Upload      common.TestResult
	Download    *common.TestResult
	DownloadErr error
}

// idleReadConn re-arms the read deadline before every Read, so "no bytes
// for idle" is a stall whatever the frame size, while absolute bounds the
// leg as a whole. It consults ctx around the re-arm: a cancellation that
// fires between the check and SetReadDeadline would otherwise be overwritten
// and leave the Read blocked until the idle timeout.
type idleReadConn struct {
	net.Conn
	ctx      context.Context
	idle     time.Duration
	absolute time.Time
}

func (c *idleReadConn) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, context.Cause(c.ctx)
	}
	deadline := time.Now().Add(c.idle)
	if !c.absolute.IsZero() && c.absolute.Before(deadline) {
		deadline = c.absolute
	}
	_ = c.Conn.SetReadDeadline(deadline)
	if c.ctx.Err() != nil {
		_ = c.Conn.SetReadDeadline(time.Now())
	}
	return c.Conn.Read(p)
}

// tcpDownloadOutcome is what downloadTCPStream measured on one stream. The
// receive window runs from the first frame header to the end frame; the
// bytes are payload only, so they can be compared with the server's count.
type tcpDownloadOutcome struct {
	bytesReceived int64
	frames        int64
	recvStart     time.Time
	recvEnd       time.Time
	firstByte     time.Time
	refused       bool
}

func downloadTCPStream(ctx context.Context, conn net.Conn, br *bufio.Reader, durationSec int, stats *tcpRunStats, onProgress func(bytesReceived int64)) (tcpDownloadOutcome, *common.TestResult, error) {
	var out tcpDownloadOutcome
	begin := time.Now()

	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	started := false
	fail := func(err error) (tcpDownloadOutcome, *common.TestResult, error) {
		if started {
			stats.stopped(common.DirectionDownload, time.Now())
		}
		if ctx.Err() != nil {
			return out, nil, context.Cause(ctx)
		}
		return out, nil, err
	}
	readErr := func(err error) error {
		return tcpDownloadReadError(err, out.bytesReceived, time.Since(begin), durationSec)
	}

	hdr := make([]byte, common.FrameHeaderLen)
	lastProgress := begin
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
			out.refused = true
			return fail(errDownloadRefused)
		}
		if !started {
			started = true
			out.recvStart, out.firstByte = now, now
			stats.started(common.DirectionDownload, now)
		}
		if f.Flags&common.FrameFlagEnd != 0 {
			out.recvEnd = now
			stats.stopped(common.DirectionDownload, now)
			started = false
			break
		}
		if f.Length > common.MaxFrameBytes {
			return fail(fmt.Errorf("download: frame of %d bytes exceeds the %d byte limit", f.Length, common.MaxFrameBytes))
		}

		remaining := int64(f.Length)
		err = common.CopyCounted(br, remaining, func(n int) {
			remaining -= int64(n)
			out.bytesReceived += int64(n)

			stats.add(common.DirectionDownload, int64(n), remaining == 0)
			if onProgress != nil && time.Since(lastProgress) >= 100*time.Millisecond {
				onProgress(out.bytesReceived)
				lastProgress = time.Now()
			}
		})
		if err != nil {
			return fail(readErr(err))
		}
		out.frames++
	}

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
	return out, srv, nil
}

// tcpDownloadReadError names why a download read failed in terms an
// operator can act on: a stall, a server that ran past the requested
// length, or a connection that closed mid-leg.
func tcpDownloadReadError(err error, bytes int64, elapsed time.Duration, durationSec int) error {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		limit := time.Duration(durationSec)*time.Second + tcpDownloadGrace
		if elapsed >= limit {
			return fmt.Errorf("download did not finish within %v (%d bytes received)", limit, bytes)
		}
		if bytes == 0 {
			return fmt.Errorf("download stalled: no data within %v", writeTimeout)
		}
		return fmt.Errorf("download stalled: no data for %v after %d bytes", writeTimeout, bytes)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("download: connection closed by server after %d bytes: %w", bytes, err)
	default:
		return fmt.Errorf("download: %w", err)
	}
}

func runTCPDownloadLeg(ctx context.Context, conn net.Conn, dec *json.Decoder, testReq *common.TestRequest, stats *tcpRunStats, progressCallback common.ProgressCallback) (*common.TestResult, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	phaseStart := time.Now()
	dlSeconds := testReq.DownloadDurationSeconds()

	rc := &idleReadConn{
		Conn:     conn,
		ctx:      ctx,
		idle:     writeTimeout,
		absolute: phaseStart.Add(time.Duration(dlSeconds)*time.Second + tcpDownloadGrace),
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	br := bufio.NewReaderSize(io.MultiReader(dec.Buffered(), rc), 64*1024)
	if err := common.SkipJSONLineTail(br); err != nil {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, tcpDownloadReadError(err, 0, time.Since(phaseStart), dlSeconds)
	}

	var report func(status string, progress, elapsed float64, bytes int64)
	var onProgress func(bytesReceived int64)
	if progressCallback != nil {
		report = func(status string, progress, elapsed float64, bytes int64) {
			progressCallback(common.TestProgress{
				TestType:      testReq.TestType,
				TestSize:      testReq.Size,
				Direction:     common.DirectionDownload,
				Progress:      progress,
				ElapsedTime:   elapsed,
				BytesReceived: bytes,
				Status:        status,
			})
		}
		report("connecting", 0, 0, 0)
		onProgress = func(bytes int64) {
			elapsed := time.Since(phaseStart).Seconds()
			progress := 0.0
			if dlSeconds > 0 {
				progress = elapsed / float64(dlSeconds) * 100
				if progress > 100 {
					progress = 100
				}
			}
			report("running", progress, elapsed, bytes)
		}
	}

	out, srv, err := downloadTCPStream(ctx, conn, br, dlSeconds, stats, onProgress)
	if err != nil {
		return nil, err
	}
	if report != nil {
		report("finishing", 100, out.recvEnd.Sub(out.recvStart).Seconds(), out.bytesReceived)
	}
	down := applyClientReceiveWindow(srv, out, phaseStart, testReq)
	return &down, nil
}

// attachTCPDownload adds the download leg to a run's aggregate: the
// per-stream Download objects folded into one leg when every stream has one,
// otherwise the first stream's own failure as DownloadError. A sibling abort
// is only reported when no stream failed on its own, and a run in which no
// stream ran a download (--one-way) is left untouched. With more than one
// stream a single failed download fails the whole leg rather than reporting
// an under-counted figure.
func attachTCPDownload(total *common.TestResult, streams []tcpStreamResult, intervals []common.IntervalMetric, testType common.TestType, size common.TestSize, parallel int) {
	downs := make([]common.TestResult, 0, len(streams))
	var firstErr error
	for i := range streams {
		s := &streams[i]
		if s.Download != nil {
			downs = append(downs, *s.Download)
		}
		if s.DownloadErr == nil {
			continue
		}
		ownFailure := !errors.Is(s.DownloadErr, errSiblingDownloadFailed)
		if firstErr == nil || (ownFailure && errors.Is(firstErr, errSiblingDownloadFailed)) {
			firstErr = s.DownloadErr
		}
	}
	switch {
	case firstErr != nil:
		total.DownloadError = firstErr.Error()
	case len(downs) > 0 && len(downs) == len(streams):
		down := aggregateTCPStreams(downs, intervals, common.DirectionDownload, testType, size, parallel, 0)
		total.Download = &down
	}
}
