package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// sendStopGrace is how long before the requested duration a stream stops
// writing, so its half-close reaches the server before the server's own
// timer fires.
const sendStopGrace = 200 * time.Millisecond

// errSiblingStreamFailed is the cancellation cause used to abort the other
// streams of a parallel run once one of them has failed.
var errSiblingStreamFailed = errors.New("aborted: another parallel stream failed")

// tcpPhaseCounters is the shared accounting of one leg (upload or download)
// of a parallel TCP run. start is when the first stream began moving data
// and end when the last one stopped; active counts streams currently in the
// leg. The sampler uses them to skip connection setup and to close its last
// interval at the moment the leg actually stopped.
type tcpPhaseCounters struct {
	bytes  int64
	units  int64 // whole chunks sent (upload) or frames received (download)
	start  time.Time
	end    time.Time
	active int
}

// tcpRunStats is the state one parallel TCP run shares between its streams
// and the interval sampler, kept per direction so the two legs of a
// bidirectional run never mix into one series. All fields are guarded by mu.
type tcpRunStats struct {
	mu   sync.Mutex
	up   tcpPhaseCounters
	down tcpPhaseCounters
}

// phase returns the counters for d; mu must be held.
func (s *tcpRunStats) phase(d common.Direction) *tcpPhaseCounters {
	if d == common.DirectionDownload {
		return &s.down
	}
	return &s.up
}

func (s *tcpRunStats) started(d common.Direction, now time.Time) {
	s.mu.Lock()
	p := s.phase(d)
	if p.start.IsZero() || now.Before(p.start) {
		p.start = now
	}
	p.active++
	s.mu.Unlock()
}

func (s *tcpRunStats) stopped(d common.Direction, now time.Time) {
	s.mu.Lock()
	p := s.phase(d)
	p.active--
	if now.After(p.end) {
		p.end = now
	}
	s.mu.Unlock()
}

func (s *tcpRunStats) add(d common.Direction, n int64, unitDone bool) {
	s.mu.Lock()
	p := s.phase(d)
	p.bytes += n
	if unitDone {
		p.units++
	}
	s.mu.Unlock()
}

// snapshot returns a consistent copy of d's counters for the sampler.
func (s *tcpRunStats) snapshot(d common.Direction) tcpPhaseCounters {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.phase(d)
}

// tcpUploadOutcome is what uploadTCPStream reports for one stream.
type tcpUploadOutcome struct {
	bytesSent int64
	sendStart time.Time
	sendEnd   time.Time
	// stalled is set when a write made no progress for writeTimeout and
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
// ctx is done. Every byte is accounted to stats as it is written, which is
// what the run's sampler and progress reporter read.
func uploadTCPStream(ctx context.Context, conn net.Conn, sendChunk []byte, mss int, durationSec int, stats *tcpRunStats) (tcpUploadOutcome, error) {
	var out tcpUploadOutcome

	slice := common.MaxTCPWriteSlice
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

	_, isTLS := conn.(*tls.Conn)

	out.sendStart = time.Now()
	stats.started(common.DirectionUpload, out.sendStart)
	offset := 0

	var sendErr error
	for dataCtx.Err() == nil {
		piece := sendChunk[offset:]
		if len(piece) > slice {
			piece = piece[:slice]
		}
		deadline := time.Now().Add(writeTimeout)
		if !isTLS && !dataDeadline.IsZero() && dataDeadline.Before(deadline) {
			deadline = dataDeadline
		}
		_ = conn.SetWriteDeadline(deadline)

		n, err := conn.Write(piece)
		out.bytesSent += int64(n)
		offset += n
		chunkDone := offset >= len(sendChunk)
		if chunkDone {
			offset = 0
		}
		stats.add(common.DirectionUpload, int64(n), chunkDone)

		if err != nil {
			if dataCtx.Err() != nil || (!dataDeadline.IsZero() && !time.Now().Before(dataDeadline)) {
				break
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if isTLS {
					sendErr = fmt.Errorf("write stalled for %v: %w", writeTimeout, err)
					break
				}
				if n > 0 {
					continue
				}
				out.stalled = true
				break
			}
			sendErr = fmt.Errorf("failed to send data: %w", err)
			break
		}
	}

	out.sendEnd = time.Now()
	stats.stopped(common.DirectionUpload, out.sendEnd)
	_ = conn.SetWriteDeadline(time.Time{})
	if sendErr != nil {
		return out, sendErr
	}

	halfClose(conn)
	return out, nil
}

// applyClientWindow stamps the client's send window on a stream result.
// Throughput uses server-delivered bytes over its receive window when
// available, excluding bytes still queued in the local send buffer.
func applyClientWindow(result *common.TestResult, out tcpUploadOutcome, requestSize int64) {
	serverBytes, serverDuration := result.BytesReceived, result.Duration

	result.StartTime = out.sendStart
	result.EndTime = out.sendEnd
	result.Duration = out.sendEnd.Sub(out.sendStart).Seconds()
	result.BytesSent = out.bytesSent
	if serverBytes > out.bytesSent {
		result.BytesSent = serverBytes
	}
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

// applyClientReceiveWindow builds a stream's download result from what the
// client received and the server's sender-side account. Each leg is measured
// by its receiver: as the server's delivered bytes over the server's window
// give the upload rate, the client's payload bytes over the client's receive
// window give the download rate. Only the sender-side facts the client
// cannot know are taken from the server's frame; nothing else on it (its
// clock's timestamps, the echoed MTU hint) reaches the report.
func applyClientReceiveWindow(srv *common.TestResult, out tcpDownloadOutcome, phaseStart time.Time, testReq *common.TestRequest) common.TestResult {
	down := common.TestResult{
		Type:          testReq.TestType,
		Size:          testReq.Size,
		Parallel:      testReq.Parallel,
		Direction:     common.DirectionDownload,
		StartTime:     out.recvStart,
		EndTime:       out.recvEnd,
		Duration:      out.recvEnd.Sub(out.recvStart).Seconds(),
		BytesReceived: out.bytesReceived,
	}
	if srv != nil {
		down.BytesSent = srv.BytesSent
		down.PacketsSent = srv.PacketsSent
		down.RequestSize = srv.RequestSize
		down.TCPSendBufferKB = srv.TCPSendBufferKB
		down.TCPSendBufferIsOSDefault = srv.TCPSendBufferIsOSDefault
		down.TCPRetransmissions = srv.TCPRetransmissions
		down.TCPTotalRetransmissions = srv.TCPTotalRetransmissions
		down.TCPFastRetransmissions = srv.TCPFastRetransmissions
		down.TCPTimeoutRetransmissions = srv.TCPTimeoutRetransmissions
		down.TCPRTOTimeouts = srv.TCPRTOTimeouts
		down.TCPRTORecoveries = srv.TCPRTORecoveries
		down.TCPRTORecoveryTime = srv.TCPRTORecoveryTime
		down.TCPRetransmitMethod = srv.TCPRetransmitMethod
		down.Aborted = srv.Aborted
		down.CongestionControl = srv.CongestionControl

		down.CapturePressure = srv.CapturePressure
	}

	switch {
	case down.CongestionControl == nil:
		down.CongestionControl = oldServerTCPCongestion()

	default:
		cc := *down.CongestionControl
		cc.Side = common.CCSideServer
		down.CongestionControl = &cc
	}
	if !out.firstByte.IsZero() {
		down.TimeToFirstByte = out.firstByte.Sub(phaseStart).Seconds() * 1000
	}

	throughput := common.BytesToMbps(out.bytesReceived, down.Duration)
	down.MinThroughput = throughput
	down.MeanThroughput = throughput
	down.MedianThroughput = throughput
	down.MaxThroughput = throughput
	return down
}
