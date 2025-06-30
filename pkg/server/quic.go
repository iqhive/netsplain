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
	"log"
	"math/big"
	"net"
	"strings"
	"time"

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

func (s *Server) handleQUICSession(session quic.Connection) {
	if s.verbose {
		log.Printf("QUIC: New connection from %s", session.RemoteAddr())
	}

	stream, err := session.AcceptStream(context.Background())
	if err != nil {
		log.Printf("Error accepting QUIC stream: %v", err)
		return
	}
	defer stream.Close()

	var testParams common.QUICTestParams

	if err := json.NewDecoder(stream).Decode(&testParams); err != nil {
		log.Printf("Error decoding test parameters: %v", err)
		return
	}

	ack := map[string]string{"status": "ready"}
	if err := json.NewEncoder(stream).Encode(ack); err != nil {
		log.Printf("Error sending acknowledgment: %v", err)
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

	for {
		var packet struct {
			Timestamp int64  `json:"timestamp"`
			Data      []byte `json:"data"`
			End       bool   `json:"end"`
		}

		if err := json.NewDecoder(stream).Decode(&packet); err != nil {
			log.Printf("Error receiving data: %v", err)
			break
		}

		if packet.End {
			break
		}

		receivedTime := time.Now().UnixNano()
		bytesReceived += int64(len(packet.Data))
		packetsReceived++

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

		if err := json.NewEncoder(stream).Encode(ackPacket); err != nil {
			log.Printf("Error sending ack: %v", err)
			break
		}

		latency := float64(receivedTime-packet.Timestamp) / float64(time.Millisecond)
		latencies = append(latencies, latency)
	}

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime).Seconds()
	result.BytesReceived = bytesReceived
	result.PacketsReceived = packetsReceived

	if !firstByteTime.IsZero() {
		result.TimeToFirstByte = firstByteTime.Sub(startTime).Seconds() * 1000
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

	if err := json.NewEncoder(stream).Encode(result); err != nil {
		log.Printf("Error sending test result: %v", err)
		return
	}
	_ = stream.Close()
	select {
	case <-session.Context().Done():
	case <-time.After(5 * time.Second):
	}

	time.Sleep(200 * time.Millisecond)

	if s.verbose {
		log.Printf("QUIC test completed: %d bytes received in %.2f seconds, Throughput=%s",
			bytesReceived, result.Duration, common.FormatThroughputDual(bytesReceived, result.Duration))
	}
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
