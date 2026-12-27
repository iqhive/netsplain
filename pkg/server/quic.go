package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

func (s *Server) handleQUICConnections() error {
	cert, err := s.quicCertificate()
	if err != nil {
		return fmt.Errorf("failed to generate TLS config: %w", err)
	}
	tlsConfig := quicTLSConfig(cert)

	udpAddr, err := net.ResolveUDPAddr("udp", s.hostPort(s.quicPort))
	if err != nil {
		return fmt.Errorf("failed to resolve QUIC address: %w", err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("failed to start QUIC listener: %w", err)
	}
	// quic-go asks for 7 MB itself, which FreeBSD refuses.
	_ = common.SetUDPBuffers(udpConn)
	transport := &quic.Transport{Conn: udpConn}
	listener, err := transport.Listen(tlsConfig, nil)
	if err != nil {
		_ = transport.Close()
		_ = udpConn.Close()
		return fmt.Errorf("failed to start QUIC listener: %w", err)
	}

	s.quicConn = udpConn
	s.quicTransport = transport
	s.quicListener = listener

	if s.quicPort == 0 {
		s.quicPort = udpConn.LocalAddr().(*net.UDPAddr).Port
	}

	iqlog.Infof("QUIC server listening on %s", udpConn.LocalAddr())

	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				s.mu.Lock()
				running := s.running
				s.mu.Unlock()
				if running && !errors.Is(err, quic.ErrServerClosed) {
					iqlog.Errorf("Error accepting QUIC connection: %v", err)
				}
				return
			}

			session := quicGoSession{conn: conn}
			if !s.trackQUIC(session) {
				_ = session.CloseWithError(0, "server stopped")
				continue
			}
			go func() {
				defer s.untrackQUIC(session)
				s.handleQUICSession(session)
			}()
		}
	}()

	return nil
}

// quicPeerCloseGrace is how long a finished session waits for the client to
// close the connection before the server closes it. The client closes as
// soon as it has decoded the result, so the wait normally ends immediately;
// the bound only matters for a client that vanished.
const quicPeerCloseGrace = 5 * time.Second

// quicSessionGrace is the slack beyond the requested duration after which a
// throughput session is cut off regardless of what the client keeps sending.
const quicSessionGrace = 30 * time.Second

// maxQUICLatencySamples caps the per-frame latency samples kept for the
// final statistics, in either direction.
const maxQUICLatencySamples = 1 << 20

// quicDownloadWriteTimeout bounds one server write of the download leg. It
// mirrors the client's per-write timeout on the upload leg: a peer whose
// flow-control window stays closed for that long has stopped reading and
// must not pin the handler for the rest of the phase.
const quicDownloadWriteTimeout = 15 * time.Second

// quicDownloadResultWait bounds how long the sender waits, after its end
// frame, for the client's result frame that terminates the ack stream.
const quicDownloadResultWait = 15 * time.Second

// errFrameTooLarge is the protocol violation for a frame header whose length
// exceeds common.MaxFrameBytes; the session is torn down before any of the
// claimed payload is read.
var errFrameTooLarge = errors.New("frame exceeds the size limit")

// quicInit is the first JSON line of a QUIC session. Throughput sessions
// carry size and duration; a bidirectional one adds the mode and the length
// of the download leg. There is deliberately no payload or MTU field: the
// server never sizes a buffer from a client-supplied number.
type quicInit struct {
	Type             common.TestType `json:"type"`
	Size             common.TestSize `json:"size"`
	Duration         int             `json:"duration"`
	Mode             string          `json:"mode"`
	Proto            int             `json:"proto"`
	DownloadDuration int             `json:"download-duration"`
	// PathTag is an MP-QUIC client's path-tag token (pkg/mpquic/pathtag.go);
	// optional on MP-QUIC and from the standard QUIC test.
	PathTag string `json:"path-tag"`
}

// handleQUICSession serves one accepted QUIC connection of either library
// (the standard QUIC listener's quic-go connections and the MP-QUIC
// listener's): the first stream's init line selects the echo, sink or
// framed throughput handler.
func (s *Server) handleQUICSession(session quicSession) {
	iqlog.Debugf("QUIC: New connection from %s", session.RemoteAddr())

	defer func() { _ = session.CloseWithError(0, "session complete") }()

	acceptCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := session.AcceptStream(acceptCtx)
	if err != nil {
		iqlog.Debugf("QUIC: no stream opened by %s: %v", session.RemoteAddr(), err)
		return
	}

	// First, read the test type to determine how to handle the session.
	var init quicInit

	if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		iqlog.Errorf("Error setting read deadline: %v", err)
	}

	initDecoder := json.NewDecoder(io.LimitReader(stream, maxControlSessionBytes))
	if err := initDecoder.Decode(&init); err != nil {
		iqlog.Errorf("Error decoding test init: %v", err)
		return
	}
	if t, ok := session.(pathTagger); ok && init.PathTag != "" {
		t.SetPathTag(init.PathTag)
	}

	switch {
	case init.Type == common.QUICEchoTest:
		s.handleQUICEchoTest(stream, initDecoder)
	case init.Mode == common.QUICSinkMode:
		s.handleQUICSink(stream, io.MultiReader(initDecoder.Buffered(), stream), init.Duration)
	case init.Proto != common.QUICProtoVersion:

		iqlog.Warnf("QUIC: rejecting %s: protocol version %d, this server speaks %d", session.RemoteAddr(), init.Proto, common.QUICProtoVersion)
		_ = session.CloseWithError(quicErrProtocolViolation, "unsupported protocol version")
		return
	default:
		if err := s.handleQUICThroughput(session, stream, io.MultiReader(initDecoder.Buffered(), stream), init, remoteIP(session)); err != nil {
			_ = session.CloseWithError(quicErrProtocolViolation, err.Error())
			return
		}
	}

	_ = stream.Close()
	select {
	case <-session.Context().Done():
	case <-time.After(quicPeerCloseGrace):
	}
}

// quicErrProtocolViolation is the application error code sent when a peer
// breaks the framing rules (for example an oversized message). Untyped, so
// it is both quicSession's uint64 code and quic-go's ApplicationErrorCode.
const quicErrProtocolViolation = 1

// Handle echo-based tests (like bufferbloat latency testing). decoder is
// the session's bounded JSON decoder: one decoder for the whole session,
// because a json.Decoder buffers ahead of the object it returns and a fresh
// decoder per probe silently dropped any probe that arrived in the same read.
func (s *Server) handleQUICEchoTest(stream quicStream, decoder *json.Decoder) {
	ack := map[string]string{"status": "ready"}
	if err := json.NewEncoder(stream).Encode(ack); err != nil {
		iqlog.Errorf("Error sending acknowledgment: %v", err)
		return
	}

	encoder := json.NewEncoder(stream)

	for {
		var packet struct {
			Timestamp int64 `json:"timestamp"`
		}

		if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			iqlog.Errorf("Error setting read deadline: %v", err)
		}

		if err := decoder.Decode(&packet); err != nil {
			iqlog.Debugf("QUIC echo session ended: %v", err)
			break
		}

		response := struct {
			Received  int64 `json:"received"`
			Timestamp int64 `json:"timestamp"`
		}{
			Received:  time.Now().UnixNano(),
			Timestamp: packet.Timestamp,
		}

		if err := encoder.Encode(response); err != nil {
			iqlog.Errorf("Error sending echo response: %v", err)
			break
		}
	}
}

// handleQUICSink discards the bufferbloat load stream until the clamped
// duration elapses, without interpreting raw bytes as JSON.
func (s *Server) handleQUICSink(stream quicStream, r io.Reader, duration int) {
	if duration <= 0 {
		duration = 10
	}
	if duration > maxTestDurationSeconds {
		duration = maxTestDurationSeconds
	}
	if err := json.NewEncoder(stream).Encode(map[string]string{"status": "ready"}); err != nil {
		iqlog.Errorf("Error sending acknowledgment: %v", err)
		return
	}
	start := time.Now()
	_ = stream.SetReadDeadline(start.Add(time.Duration(duration)*time.Second + quicSessionGrace))
	n, _ := io.Copy(io.Discard, r)
	iqlog.Debugf("QUIC sink session ended: %d bytes in %.2fs", n, time.Since(start).Seconds())
}

// handleQUICThroughput serves the framed, pipelined throughput protocol
// (see common.QUICProtoVersion): payloads are discarded as they stream in,
// every frame is acknowledged, and the upload result is sent after the end
// frame. A bidirectional session then turns the stream around for the
// download leg. Each leg's result frame is annotated by the session (see
// quicSession.AnnotateResult) before it is written. It returns an error
// only for a protocol violation that warrants closing the connection
// immediately.
func (s *Server) handleQUICThroughput(session quicSession, stream quicStream, r io.Reader, init quicInit, remote netip.Addr) error {
	size := init.Size
	if size == "" {
		size = common.MediumTest
	}
	duration := init.Duration
	if duration <= 0 {
		duration = 10
	}
	if duration > maxTestDurationSeconds {
		duration = maxTestDurationSeconds
	}
	bidir := init.Mode == common.TCPBidirMode
	downloadDuration := init.DownloadDuration
	if downloadDuration <= 0 {
		downloadDuration = duration
	}
	downloadDuration = clampInt(downloadDuration, 1, maxTestDurationSeconds)

	if err := json.NewEncoder(stream).Encode(map[string]string{"status": "ready"}); err != nil {
		iqlog.Errorf("Error sending acknowledgment: %v", err)
		return nil
	}

	startTime := time.Now()
	deadline := startTime.Add(time.Duration(duration)*time.Second + quicSessionGrace)
	_ = stream.SetReadDeadline(deadline)
	_ = stream.SetWriteDeadline(deadline)

	header := make([]byte, common.QUICFrameHeaderLen)
	ack := make([]byte, common.QUICAckLen)
	var bytesReceived, frames int64
	var firstByteTime time.Time
	endSeen := false

	br := bufio.NewReaderSize(r, 64*1024)
	if err := common.SkipJSONLineTail(br); err != nil {
		iqlog.Debugf("QUIC throughput session ended before the first frame: %v", err)
		return nil
	}

	for {
		if _, err := io.ReadFull(br, header); err != nil {
			iqlog.Debugf("QUIC throughput session ended: %v", err)
			break
		}
		length := binary.BigEndian.Uint32(header[0:4])
		flags := binary.BigEndian.Uint32(header[4:8])
		if flags&common.QUICFrameFlagEnd != 0 {
			endSeen = true
			break
		}
		if length > common.MaxQUICFrameBytes {
			iqlog.Warnf("QUIC throughput session from %s aborted: frame of %d bytes exceeds the limit", remote, length)
			return errFrameTooLarge
		}
		if _, err := io.CopyN(io.Discard, br, int64(length)); err != nil {
			iqlog.Debugf("QUIC throughput session ended mid-frame: %v", err)
			break
		}
		now := time.Now()
		if frames == 0 {
			firstByteTime = now
		}
		bytesReceived += int64(length)
		frames++

		binary.BigEndian.PutUint64(ack[0:8], uint64(now.UnixNano()))
		copy(ack[8:16], header[8:16])
		if _, err := stream.Write(ack); err != nil {
			iqlog.Debugf("QUIC throughput session: ack failed: %v", err)
			break
		}
	}

	endTime := time.Now()
	result := common.TestResult{
		Type:            common.QUICTest,
		Size:            size,
		StartTime:       startTime,
		EndTime:         endTime,
		Duration:        endTime.Sub(startTime).Seconds(),
		BytesReceived:   bytesReceived,
		PacketsReceived: frames,
	}
	if !firstByteTime.IsZero() {
		result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000
	}
	if result.Duration > 0 {
		throughput := common.BytesToMbps(bytesReceived, result.Duration)
		result.MinThroughput = throughput
		result.MeanThroughput = throughput
		result.MedianThroughput = throughput
		result.MaxThroughput = throughput
	}

	session.AnnotateResult(common.DirectionUpload, &result)
	result.CapturePressure = s.capturePressure(startTime, endTime)
	if err := common.WriteResultFrame(stream, &result); err != nil {
		iqlog.Errorf("Error sending test result: %v", err)
		return nil
	}

	iqlog.Debugf("QUIC test completed: %d bytes in %d frames over %.2f seconds, Throughput=%s",
		bytesReceived, frames, result.Duration, common.FormatThroughputDual(bytesReceived, result.Duration))

	if bidir && endSeen {
		s.quicDownloadPhase(session, stream, br, remote, size, downloadDuration)
	}
	return nil
}

// quicAckOutcome is what the download leg's ack reader hands back when the
// client's ack stream ends: the round trips it measured and, when the
// client finished cleanly, the client's own result frame.
type quicAckOutcome struct {
	rtts   []float64
	result *common.TestResult
	err    error
}

// quicDownloadPhase is the server->client leg of a bidirectional QUIC test,
// run on the same stream right after the upload result frame. The server
// streams fixed 64 KiB frames for durationSec while the client acks each one
// with an echo of its send timestamp, then writes an end frame, waits for
// the client's result frame (which, the stream being ordered, guarantees
// every ack has been read), and finally writes its own result frame with
// the sender-side figures and the round-trip statistics.
func (s *Server) quicDownloadPhase(session quicSession, stream quicStream, br *bufio.Reader, remote netip.Addr, size common.TestSize, durationSec int) {
	deadline := time.Now().Add(time.Duration(durationSec)*time.Second + quicSessionGrace)
	_ = stream.SetReadDeadline(deadline)
	_ = stream.SetWriteDeadline(deadline)

	dlCtx := s.downloadContext()

	hdr := make([]byte, common.FrameHeaderLen)
	release, ok := s.acquireDownloadSlot(remote)
	if !ok {
		common.PutFrameHeader(hdr, 0, common.FrameFlagEnd|common.FrameFlagRefused, time.Now())
		_ = stream.SetWriteDeadline(time.Now().Add(quicDownloadWriteTimeout))
		if _, err := stream.Write(hdr); err != nil {
			iqlog.Debugf("QUIC download refused-frame write to %s failed: %v", remote, err)
		}
		return
	}
	defer release()

	ackCh := make(chan quicAckOutcome, 1)
	go func() {
		var out quicAckOutcome
		ack := make([]byte, common.QUICAckLen)
		for {
			if _, err := io.ReadFull(br, ack); err != nil {
				out.err = err
				break
			}
			second := binary.BigEndian.Uint64(ack[8:16])
			if binary.BigEndian.Uint64(ack[0:8]) == common.ResultMarker {
				out.result, out.err = common.ReadResultFrameBody(br, second)
				break
			}
			rtt := float64(time.Now().UnixNano()-int64(second)) / float64(time.Millisecond)
			if len(out.rtts) < maxQUICLatencySamples {
				out.rtts = append(out.rtts, rtt)
			}
		}
		ackCh <- out
	}()

	frame := make([]byte, common.FrameHeaderLen+common.QUICMaxFrameChunk)
	_, _ = rand.Read(frame[common.FrameHeaderLen:])

	var bytesSent, frames int64
	stalled := false
	start := time.Now()
	phaseEnd := start.Add(time.Duration(durationSec) * time.Second)
	for time.Now().Before(phaseEnd) && dlCtx.Err() == nil {
		now := time.Now()
		common.PutFrameHeader(frame, common.QUICMaxFrameChunk, 0, now)
		_ = stream.SetWriteDeadline(now.Add(quicDownloadWriteTimeout))
		if _, err := stream.Write(frame); err != nil {
			iqlog.Debugf("QUIC download to %s stalled after %d frames: %v", remote, frames, err)
			stalled = true
			break
		}
		bytesSent += common.QUICMaxFrameChunk
		frames++
	}
	end := time.Now()

	if stalled {
		return
	}

	common.PutFrameHeader(hdr, 0, common.FrameFlagEnd, end)
	_ = stream.SetWriteDeadline(time.Now().Add(quicDownloadWriteTimeout))
	if _, err := stream.Write(hdr); err != nil {
		iqlog.Debugf("QUIC download end-frame write to %s failed: %v", remote, err)
		return
	}

	// Waiting for the client's result frame is what makes the round-trip set
	// complete; a client that never sends it gets a result with whatever
	// arrived before the ack stream ended, or none at all.
	var acks quicAckOutcome
	select {
	case acks = <-ackCh:
		if acks.err != nil {
			iqlog.Debugf("QUIC download to %s: ack stream ended: %v", remote, acks.err)
		}
	case <-time.After(quicDownloadResultWait):
		iqlog.Debugf("QUIC download to %s: no client result frame within %s", remote, quicDownloadResultWait)
	}

	result := common.TestResult{
		Type:        common.QUICTest,
		Size:        size,
		Direction:   common.DirectionDownload,
		StartTime:   start,
		EndTime:     end,
		Duration:    end.Sub(start).Seconds(),
		BytesSent:   bytesSent,
		PacketsSent: frames,
		RequestSize: common.QUICMaxFrameChunk,
	}
	if len(acks.rtts) > 0 {
		result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(acks.rtts)
	}
	if len(acks.rtts) >= 2 {
		result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(acks.rtts)
	}
	session.AnnotateResult(common.DirectionDownload, &result)
	result.CapturePressure = s.capturePressure(start, end)
	_ = stream.SetWriteDeadline(time.Now().Add(quicDownloadWriteTimeout))
	if err := common.WriteResultFrame(stream, &result); err != nil {
		iqlog.Debugf("QUIC download result-frame write to %s failed: %v", remote, err)
	}

	var clientBytes int64
	if acks.result != nil {
		clientBytes = acks.result.BytesReceived
	}
	iqlog.Debugf("QUIC download to %s completed: %d bytes in %d frames over %.2fs, client received %d, %d round trips",
		remote, bytesSent, frames, result.Duration, clientBytes, len(acks.rtts))
}

// generateTLSConfig returns a QUIC TLS configuration with a freshly
// generated self-signed certificate, for callers without a Server.
func generateTLSConfig() (*tls.Config, error) {
	cert, err := newSelfSignedCertificate()
	if err != nil {
		return nil, err
	}
	return quicTLSConfig(cert), nil
}

// quicTLSConfig is the QUIC listener's TLS configuration for cert, with the
// ALPN the client offers.
func quicTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"netsplain-quic"},
	}
}
