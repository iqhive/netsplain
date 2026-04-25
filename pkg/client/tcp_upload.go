package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// maxTCPWriteSlice bounds each write while a timed upload is active.
const maxTCPWriteSlice = 256 * 1024

// sendStopGrace is how long before the requested duration a stream stops
// writing, so its half-close reaches the server before the server's own
// timer fires.
const tcpUploadWriteTimeout = 10 * time.Second

const sendStopGrace = 200 * time.Millisecond

// tcpRunStats is the state one parallel TCP run shares between its streams
// and the interval sampler. All fields are guarded by mu.
type tcpRunStats struct {
	mu          sync.Mutex
	bytesSent   int64
	packetsSent int64
	// sendStart is when the first stream began writing and sendEnd when the
	// last one stopped; activeSenders counts streams currently writing. The
	// sampler uses them to skip connection setup and to close its last
	// interval at the moment sending actually stopped.
	sendStart     time.Time
	sendEnd       time.Time
	activeSenders int
}

func (s *tcpRunStats) senderStarted(now time.Time) {
	s.mu.Lock()
	if s.sendStart.IsZero() || now.Before(s.sendStart) {
		s.sendStart = now
	}
	s.activeSenders++
	s.mu.Unlock()
}

func (s *tcpRunStats) senderStopped(now time.Time) {
	s.mu.Lock()
	s.activeSenders--
	if now.After(s.sendEnd) {
		s.sendEnd = now
	}
	s.mu.Unlock()
}

func (s *tcpRunStats) add(n int64, chunkDone bool) {
	s.mu.Lock()
	s.bytesSent += n
	if chunkDone {
		s.packetsSent++
	}
	s.mu.Unlock()
}

// tcpUploadOutcome is what uploadTCPStream reports for one stream.
type tcpUploadOutcome struct {
	firstWrite time.Time
	bytesSent  int64
	sendStart  time.Time
	sendEnd    time.Time
	// stalled is set when a write made no progress for tcpUploadWriteTimeout and
	// sending was therefore stopped early.
	stalled bool
}

// halfClose shuts the write side of a TCP or TLS connection so the peer
// reads EOF; errors are ignored (after a timed-out TLS write it cannot
// succeed, and the server's own timer still ends the test).
func halfClose(conn net.Conn) {
	switch v := conn.(type) {
	case *net.TCPConn:
		_ = v.CloseWrite()
	case *tls.Conn:
		_ = v.CloseWrite()
	}
}

// uploadTCPStream streams sendChunk over conn until sendStopGrace before
// durationSec has elapsed (or ctx is cancelled: an auto-mode plateau or a
// sibling stream's failure), then half-closes the connection so the server
// reports its result immediately. It writes bounded, MSS-aligned slices,
// caps every write deadline at the end of the send window, and accounts
// partial writes, so a slow link is neither declared stalled nor left with a
// write in flight when the server closes. A zero durationSec sends until
// ctx is done.
func uploadTCPStream(ctx context.Context, conn net.Conn, sendChunk []byte, mss int, durationSec int, stats *tcpRunStats, onProgress func(bytesSent int64)) (tcpUploadOutcome, error) {
	var out tcpUploadOutcome

	slice := maxTCPWriteSlice
	if mss > 0 {
		if aligned := (slice / mss) * mss; aligned > 0 {
			slice = aligned
		}
	}

	dataCtx := ctx
	var dataDeadline time.Time
	if durationSec > 0 {
		dataDeadline = time.Now().Add(time.Duration(durationSec)*time.Second - sendStopGrace)
		var cancel context.CancelFunc
		dataCtx, cancel = context.WithDeadline(ctx, dataDeadline)
		defer cancel()
	}

	// crypto/tls leaves the connection unusable after a timed-out write (a
	// partial record cannot be resumed and the peer sees a bad record MAC),
	// so a TLS write is never clipped to the send window: the bounded slice
	// keeps the overshoot small, and a real stall ends the stream.
	_, isTLS := conn.(*tls.Conn)

	out.sendStart = time.Now()
	stats.senderStarted(out.sendStart)
	lastProgress := out.sendStart
	offset := 0

	var sendErr error
	for dataCtx.Err() == nil {
		piece := sendChunk[offset:]
		if len(piece) > slice {
			piece = piece[:slice]
		}
		deadline := time.Now().Add(tcpUploadWriteTimeout)
		if !isTLS && !dataDeadline.IsZero() && dataDeadline.Before(deadline) {
			deadline = dataDeadline
		}
		_ = conn.SetWriteDeadline(deadline)

		n, err := conn.Write(piece)
		if n > 0 && out.firstWrite.IsZero() {
			out.firstWrite = time.Now()
		}
		out.bytesSent += int64(n)
		offset += n
		chunkDone := offset >= len(sendChunk)
		if chunkDone {
			offset = 0
		}
		stats.add(int64(n), chunkDone)

		if err != nil {
			if dataCtx.Err() != nil || (!dataDeadline.IsZero() && !time.Now().Before(dataDeadline)) {
				// The send window closed while this write was in flight:
				// that is the normal end of sending, not a failure.
				break
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if isTLS {
					sendErr = fmt.Errorf("write stalled for %v: %w", tcpUploadWriteTimeout, err)
					break
				}
				if n > 0 {
					continue // slow but alive: progress was made within the deadline
				}
				out.stalled = true
				break
			}
			sendErr = fmt.Errorf("failed to send data: %w", err)
			break
		}

		if onProgress != nil && time.Since(lastProgress) >= 100*time.Millisecond {
			onProgress(out.bytesSent)
			lastProgress = time.Now()
		}
	}

	out.sendEnd = time.Now()
	stats.senderStopped(out.sendEnd)
	_ = conn.SetWriteDeadline(time.Time{})
	if sendErr != nil {
		return out, sendErr
	}
	// Signal completion to the receiver.
	halfClose(conn)
	return out, nil
}

// applyClientWindow records the local send interval and uses the delivered byte count when available.
func applyClientWindow(result *common.TestResult, out tcpUploadOutcome, requestSize int64) {
	serverBytes, serverDuration := result.BytesReceived, result.Duration

	// Client-clock timestamps: the server's are on another clock and mixing
	// the two skewed the aggregate duration.
	result.StartTime = out.sendStart
	result.EndTime = out.sendEnd
	result.Duration = out.sendEnd.Sub(out.sendStart).Seconds()
	result.BytesSent = out.bytesSent
	result.RequestSize = requestSize

	var throughput float64
	switch {
	case serverBytes > 0 && serverDuration > 0:
		throughput = common.BytesToMbps(serverBytes, serverDuration)

	default:
		throughput = common.BytesToMbps(out.bytesSent, result.Duration)
	}
	result.MinThroughput = throughput
	result.MeanThroughput = throughput
	result.MedianThroughput = throughput
	result.MaxThroughput = throughput
}
