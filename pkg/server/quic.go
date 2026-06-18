package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

func (s *Server) handleQUICConnections() error {
	tlsConfig, err := generateTLSConfig()
	if err != nil {
		return fmt.Errorf("failed to generate TLS config: %w", err)
	}

	udpAddr, err := net.ResolveUDPAddr("udp", s.hostPort(s.quicPort))
	if err != nil {
		return fmt.Errorf("failed to resolve QUIC address: %w", err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("failed to start QUIC listener: %w", err)
	}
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
			session, err := listener.Accept(context.Background())
			if err != nil {
				s.mu.Lock()
				running := s.running
				s.mu.Unlock()
				if running && !errors.Is(err, quic.ErrServerClosed) {
					log.Printf("Error accepting QUIC connection: %v", err)
				}
				return
			}

			if !s.trackQUIC(session) {
				_ = session.CloseWithError(0, "server stopped")
				return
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

type quicInit struct {
	Type             common.TestType `json:"type"`
	Size             common.TestSize `json:"size"`
	Duration         int             `json:"duration"`
	Mode             string          `json:"mode"`
	Proto            int             `json:"proto"`
	DownloadDuration int             `json:"download-duration"`
}

func (s *Server) handleQUICSession(session *quic.Conn) {
	iqlog.Debugf("QUIC: New connection from %s", session.RemoteAddr())

	defer func() { _ = session.CloseWithError(0, "session complete") }()

	acceptCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := session.AcceptStream(acceptCtx)
	if err != nil {
		iqlog.Debugf("QUIC: no stream opened by %s: %v", session.RemoteAddr(), err)
		return
	}

	var init quicInit

	if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		iqlog.Errorf("Error setting read deadline: %v", err)
	}

	initDecoder := json.NewDecoder(io.LimitReader(stream, maxControlSessionBytes))
	if err := initDecoder.Decode(&init); err != nil {
		iqlog.Errorf("Error decoding test init: %v", err)
		return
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
		if err := s.handleQUICThroughput(stream, io.MultiReader(initDecoder.Buffered(), stream), init, remoteIP(session)); err != nil {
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

const quicErrProtocolViolation quic.ApplicationErrorCode = 1

func (s *Server) handleQUICEchoTest(stream *quic.Stream, decoder *json.Decoder) {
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

func (s *Server) handleQUICSink(stream *quic.Stream, r io.Reader, duration int) {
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

func (s *Server) handleQUICThroughput(stream *quic.Stream, r io.Reader, init quicInit, remote netip.Addr) error {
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
			iqlog.Warnf("QUIC throughput session on stream %d aborted: frame of %d bytes exceeds the limit", stream.StreamID(), length)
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

	if err := common.WriteResultFrame(stream, &result); err != nil {
		iqlog.Errorf("Error sending test result: %v", err)
		return nil
	}

	iqlog.Debugf("QUIC test completed: %d bytes in %d frames over %.2f seconds, Throughput=%s",
		bytesReceived, frames, result.Duration, common.FormatThroughputDual(bytesReceived, result.Duration))

	if bidir && endSeen {
		s.quicDownloadPhase(stream, br, remote, size, downloadDuration)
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

func (s *Server) quicDownloadPhase(stream *quic.Stream, br *bufio.Reader, remote netip.Addr, size common.TestSize, durationSec int) {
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

func generateTLSConfig() (*tls.Config, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour * 24 * 180),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"netsplain-quic"},
	}, nil
}
