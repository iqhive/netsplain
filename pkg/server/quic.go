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

// errFrameTooLarge is the protocol violation for a frame header whose length
// exceeds common.MaxFrameBytes; the session is torn down before any of the
// claimed payload is read.
var errFrameTooLarge = errors.New("frame exceeds the size limit")

type quicInit struct {
	Type     common.TestType `json:"type"`
	Size     common.TestSize `json:"size"`
	Duration int             `json:"duration"`
	Mode     string          `json:"mode"`
	Proto    int             `json:"proto"`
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

	return nil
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
