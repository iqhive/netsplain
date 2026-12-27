package server

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
)

// tcpDownloadWriteTimeout bounds each server write of the download leg. It
// mirrors the client's per-write timeout on the upload leg, so a peer that
// stops reading is cut off in the same time whichever way the data flows.
const tcpDownloadWriteTimeout = 10 * time.Second

// tcpRetransmitMethodServer labels retransmission counts read from the
// server's own socket, so a report can tell them from the client's.
const tcpRetransmitMethodServer = "tcp_info (server)"

// tcpRetransmitMethodServerBytes labels a server whose statistics count
// retransmitted bytes (Windows' SIO_TCP_INFO): the segment total is
// derived from them at the send MSS.
const tcpRetransmitMethodServerBytes = "sio_tcp_info (server, segments from bytes)"

// tcpDownloadPhase is the server->client leg of a bidirectional TCP test. It
// runs on the client's connection right after the upload result was sent,
// streams length-framed random payload for durationSec, then writes an end
// frame and a result frame describing what was sent, and half-closes. The
// client measures the leg from what it receives; the result frame only
// supplies the sender-side figures (bytes sent, frame size, socket state)
// and, from diag, the server's view of the connection at the end of the leg.
func (s *Server) tcpDownloadPhase(conn net.Conn, p common.TCPTestParams, testType common.TestType, durationSec int, diag *connDiag) {
	_ = conn.SetReadDeadline(time.Time{})

	// Keep reading the client for the whole phase. On the EOF path this
	// returns at once; on the timer path it consumes the tail the client is
	// still sending, because closing a socket with unread bytes sends a RST
	// that would destroy the download the client is in the middle of
	// receiving.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		drainUntilEOF(conn, time.Duration(durationSec)*time.Second+closeDrainTimeout)
	}()
	defer wg.Wait()

	hdr := make([]byte, common.FrameHeaderLen)

	release, ok := s.acquireDownloadSlot(remoteIP(conn))
	if !ok {
		common.PutFrameHeader(hdr, 0, common.FrameFlagEnd|common.FrameFlagRefused, time.Now())
		_ = conn.SetWriteDeadline(time.Now().Add(tcpDownloadWriteTimeout))
		if _, err := conn.Write(hdr); err != nil {
			iqlog.Debugf("TCP download refused-frame write to %s failed: %v", conn.RemoteAddr(), err)
		}
		halfCloseConn(conn)
		return
	}
	defer release()

	if p.BufferSize > 0 {
		if tc := common.TCPConnOf(conn); tc != nil {
			if err := tc.SetWriteBuffer(p.BufferSize * 1024); err != nil {
				iqlog.Debugf("TCP download: set write buffer to %d KB failed: %v", p.BufferSize, err)
			}
		}
	}

	payloadLen := common.MaxTCPWriteSlice - common.FrameHeaderLen
	if mss := common.TCPMaxSeg(conn); mss > 0 {
		payloadLen = common.AlignBytesToMSS(common.MaxTCPWriteSlice, mss) - common.FrameHeaderLen
	}
	frame := make([]byte, common.FrameHeaderLen+payloadLen)
	_, _ = rand.Read(frame[common.FrameHeaderLen:])

	_, isTLS := conn.(*tls.Conn)
	dlCtx := s.dlCtx
	var bytesSent, frames int64
	stalled, partial := false, false

	start := time.Now()
	phaseEnd := start.Add(time.Duration(durationSec) * time.Second)
	limit := phaseEnd.Add(common.TCPDownloadGrace)
	for time.Now().Before(phaseEnd) && dlCtx.Err() == nil {
		common.PutFrameHeader(frame, uint32(payloadLen), 0, time.Now())
		if ok, part := writeTCPFrame(conn, frame, isTLS, limit); !ok {
			stalled, partial = true, part
			break
		}
		bytesSent += int64(payloadLen)
		frames++
	}
	end := time.Now()

	outcome := "completed"
	if stalled {
		outcome = "stalled"
	}
	iqlog.Debugf("TCP download to %s %s: %d frames, %d bytes in %.2fs", conn.RemoteAddr(), outcome, frames, bytesSent,
		end.Sub(start).Seconds())

	if stalled {
		_ = conn.SetReadDeadline(time.Now())
	}
	if partial {
		return
	}

	common.PutFrameHeader(hdr, 0, common.FrameFlagEnd, end)
	_ = conn.SetWriteDeadline(tcpDownloadWriteDeadline(limit))
	if _, err := conn.Write(hdr); err != nil {
		iqlog.Debugf("TCP download end-frame write to %s failed: %v", conn.RemoteAddr(), err)
		return
	}

	kb, _ := common.TCPSendBufferKB(conn)
	result := common.TestResult{
		Type:                     testType,
		Size:                     p.Size,
		Parallel:                 p.Parallel,
		Direction:                common.DirectionDownload,
		StartTime:                start,
		EndTime:                  end,
		Duration:                 end.Sub(start).Seconds(),
		BytesSent:                bytesSent,
		PacketsSent:              frames,
		RequestSize:              int64(payloadLen),
		MTUHint:                  p.MTUHint,
		TCPSendBufferKB:          kb,
		TCPSendBufferIsOSDefault: p.BufferSize <= 0,
	}
	switch {
	case runtime.GOOS == "linux":
		retrans := common.TCPTotalRetrans(conn)
		result.TCPTotalRetransmissions = retrans
		result.TCPRetransmissions = retrans
		result.TCPRetransmitMethod = tcpRetransmitMethodServer

	default:
		if ks, ok := common.ReadTCPKernelStats(conn); ok {
			retrans := ks.EstimatedRetransSegments()
			result.TCPTotalRetransmissions = retrans
			result.TCPRetransmissions = retrans
			result.TCPFastRetransmissions = ks.FastRetrans
			result.TCPTimeoutRetransmissions = ks.TimeoutEpisodes
			result.TCPRetransmitMethod = tcpRetransmitMethodServer
			if runtime.GOOS == "windows" {
				result.TCPRetransmitMethod = tcpRetransmitMethodServerBytes
			}
		}
	}
	if stalled {
		result.Aborted = "write-stalled"
	}
	result.ServerConn = diag.finish(conn)

	result.CongestionControl = common.LocalTCPCongestion(conn, common.CCSideServer)

	result.CapturePressure = s.capturePressure(start, end)
	_ = conn.SetWriteDeadline(tcpDownloadWriteDeadline(limit))
	if err := common.WriteResultFrame(conn, &result); err != nil {
		iqlog.Debugf("TCP download result-frame write to %s failed: %v", conn.RemoteAddr(), err)
	}
	halfCloseConn(conn)
}

// tcpDownloadWriteDeadline is the deadline of a write that starts now, in a
// leg whose last byte must be out by limit.
func tcpDownloadWriteDeadline(limit time.Time) time.Time {
	deadline := time.Now().Add(tcpDownloadWriteTimeout)
	if limit.Before(deadline) {
		return limit
	}
	return deadline
}

// writeTCPFrame writes frame completely under per-write deadlines. ok is
// false when it could not; partial then says whether some of the frame
// reached the socket, in which case the stream is no longer frame-aligned
// and nothing further may be written on it.
//
// A plain TCP write that timed out after making progress is resumed from
// where it stopped, until limit: the peer is slow rather than gone, and
// because the client parses by length a frame must be finished or abandoned,
// never followed by a fresh header. Without the limit a peer that takes a
// few bytes at a time would hold its download slot for as long as it liked.
// crypto/tls makes a write timeout permanent (every later Write fails at
// once), so there the first timeout ends the leg, as does a timeout with no
// progress at all.
func writeTCPFrame(conn net.Conn, frame []byte, isTLS bool, limit time.Time) (ok, partial bool) {
	written := 0
	for written < len(frame) {
		_ = conn.SetWriteDeadline(tcpDownloadWriteDeadline(limit))
		n, err := conn.Write(frame[written:])
		written += n
		if err == nil {
			continue
		}
		ne, isNet := errors.AsType[net.Error](err)
		if isNet && ne.Timeout() && !isTLS && n > 0 && time.Now().Before(limit) {
			continue
		}
		return false, written > 0 && written < len(frame)
	}
	return true, false
}
