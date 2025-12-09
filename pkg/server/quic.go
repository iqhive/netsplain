package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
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

	var quicAddrStr string
	switch {
	case len(s.address) > 2 && s.address[0] == '[' && s.address[len(s.address)-1] == ']':
		ipAddress := s.address[1 : len(s.address)-1]
		quicAddrStr = fmt.Sprintf("[%s]:%d", ipAddress, s.quicPort)

	default:
		quicAddrStr = net.JoinHostPort(strings.Trim(s.address, "[]"), fmt.Sprint(s.quicPort))
	}

	listener, err := quic.ListenAddr(quicAddrStr, tlsConfig, nil)
	if err != nil {
		return fmt.Errorf("failed to start QUIC listener: %w", err)
	}

	s.quicListener = listener

	if s.quicPort == 0 {
		s.quicPort = listener.Addr().(*net.UDPAddr).Port
	}

	log.Printf("QUIC server listening on %s", quicAddrStr)

	go func() {
		for {
			session, err := listener.Accept(context.Background())
			if err != nil {
				s.mu.Lock()
				running := s.running
				s.mu.Unlock()
				if running {
					log.Printf("Error accepting QUIC connection: %v", err)
				}
				return
			}

			go s.handleQUICSession(session)
		}
	}()

	return nil
}

const maxControlSessionBytes = 16 << 20

func (s *Server) handleQUICSession(session quic.Connection) {
	iqlog.Debugf("QUIC: New connection from %s", session.RemoteAddr())

	acceptCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := session.AcceptStream(acceptCtx)
	if err != nil {
		iqlog.Debugf("QUIC: no stream opened by %s: %v", session.RemoteAddr(), err)
		return
	}
	defer stream.Close()

	// First, read the test type to determine how to handle the session.
	// Throughput sessions also carry size and duration.
	var init struct {
		Mode     string          `json:"mode"`
		Type     common.TestType `json:"type"`
		Size     common.TestSize `json:"size"`
		Duration int             `json:"duration"`
	}

	// Bound the time a client may take to send the test init.
	if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		iqlog.Errorf("Error setting read deadline: %v", err)
	}

	// The init decoder is bounded and kept for the echo path (it may hold
	// read-ahead); the throughput path reads unbounded payloads and chains
	// the read-ahead back in front of the stream.
	initDecoder := json.NewDecoder(io.LimitReader(stream, maxControlSessionBytes))
	if err := initDecoder.Decode(&init); err != nil {
		iqlog.Errorf("Error decoding test init: %v", err)
		return
	}

	switch {
	case init.Type == common.QUICTest && (init.Mode == "echo" || init.Size == ""):
		s.handleQUICEchoTest(stream, initDecoder)
	default:
		s.handleQUICThroughputTest(stream, io.MultiReader(initDecoder.Buffered(), stream), init.Size, init.Duration)
	}
}

// Handle echo-based tests (like bufferbloat latency testing). decoder is
// the session's bounded JSON decoder: one decoder for the whole session,
// so that a probe buffered with the session header remains available.
func (s *Server) handleQUICEchoTest(stream quic.Stream, decoder *json.Decoder) {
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

		// Drop sessions that stop probing (prevents unbounded goroutine
		// accumulation); normal probes arrive far more frequently.
		if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			iqlog.Errorf("Error setting read deadline: %v", err)
		}

		if err := decoder.Decode(&packet); err != nil {
			iqlog.Debugf("QUIC echo session ended: %v", err)
			break
		}

		// Echo back the packet with receive timestamp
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

// Handle throughput-based tests (standard QUIC tests)
func (s *Server) handleQUICThroughputTest(stream quic.Stream, r io.Reader, size common.TestSize, duration int) {
	testParams := common.QUICTestParams{
		Size:     size,
		Duration: duration,
	}
	if testParams.Size == "" {
		testParams.Size = common.MediumTest
	}
	if testParams.Duration <= 0 {
		testParams.Duration = 10
	}

	ack := map[string]string{"status": "ready"}
	if err := json.NewEncoder(stream).Encode(ack); err != nil {
		iqlog.Errorf("Error sending acknowledgment: %v", err)
		return
	}

	startTime := time.Now()
	result := common.TestResult{
		Type:      common.QUICTest,
		Size:      testParams.Size,
		StartTime: startTime,
	}

	bytesReceived := int64(0)
	packetsReceived := int64(0)
	latencies := make([]float64, 0)
	firstByteTime := time.Time{}

	// One decoder/encoder for the session: a fresh json.Decoder per message
	// discards whatever it had buffered beyond the message it returned.
	decoder := json.NewDecoder(r)
	encoder := json.NewEncoder(stream)

	// Bound each read so an abandoned session cannot pin the goroutine
	// past the test duration.
	readTimeout := time.Duration(testParams.Duration)*time.Second + 30*time.Second

	for {
		var packet struct {
			Timestamp int64  `json:"timestamp"`
			Data      []byte `json:"data"`
			End       bool   `json:"end"`
		}

		if err := stream.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			iqlog.Errorf("Error setting read deadline: %v", err)
		}
		if err := decoder.Decode(&packet); err != nil {
			iqlog.Debugf("QUIC throughput session ended: %v", err)
			break
		}

		if packet.End {
			break
		}

		receivedTime := time.Now().UnixNano()
		bytesReceived += int64(len(packet.Data))
		packetsReceived++

		// Track time to first byte
		if bytesReceived == int64(len(packet.Data)) && len(packet.Data) > 0 {
			firstByteTime = time.Now()
		}

		ackPacket := struct {
			Received  int64 `json:"received"`
			Timestamp int64 `json:"timestamp"`
		}{
			Received:  receivedTime,
			Timestamp: packet.Timestamp,
		}

		if err := encoder.Encode(ackPacket); err != nil {
			iqlog.Errorf("Error sending ack: %v", err)
			break
		}

		latency := float64(receivedTime-packet.Timestamp) / float64(time.Millisecond)
		latencies = append(latencies, latency)
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()
	result.BytesReceived = bytesReceived
	result.PacketsReceived = packetsReceived

	// Calculate TTFB in milliseconds
	if !firstByteTime.IsZero() {
		result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000 // Convert to ms
	}

	if len(latencies) > 0 {
		result.MinLatency, result.MeanLatency, result.MedianLatency, result.MaxLatency = common.CalculateStatistics(latencies)
	}

	if len(latencies) >= 2 {
		result.MinJitter, result.MeanJitter, result.MedianJitter, result.MaxJitter, result.JitterP95, result.JitterP99 = common.CalculateJitterStatistics(latencies)
	}

	if result.Duration > 0 {
		throughput := common.BytesToMbps(bytesReceived, result.Duration)
		result.MinThroughput = throughput
		result.MeanThroughput = throughput
		result.MedianThroughput = throughput
		result.MaxThroughput = throughput
	}

	if err := encoder.Encode(result); err != nil {
		iqlog.Errorf("Error sending test result: %v", err)
		return
	}

	time.Sleep(200 * time.Millisecond)

	iqlog.Debugf("QUIC test completed: %d bytes received in %.2f seconds, Throughput=%s",
		bytesReceived, result.Duration, common.FormatThroughputDual(bytesReceived, result.Duration))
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
