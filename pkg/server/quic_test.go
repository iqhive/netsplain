package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

func TestGenerateTLSConfig(t *testing.T) {
	config, err := generateTLSConfig()
	if err != nil {
		t.Fatalf("Failed to generate TLS config: %v", err)
	}

	if config == nil {
		t.Fatal("Generated TLS config is nil")
	}

	if len(config.Certificates) != 1 {
		t.Errorf("Expected 1 certificate, got %d", len(config.Certificates))
	}

	if len(config.NextProtos) != 1 || config.NextProtos[0] != "netsplain-quic" {
		t.Errorf("Unexpected NextProtos: %v", config.NextProtos)
	}
}

func TestQUICWithTLS(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer func() {
		if err := s.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	time.Sleep(100 * time.Millisecond)

	addr := s.quicListener.Addr().String()

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"netsplain-quic"},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, addr, tlsConfig, nil)
	if err != nil {
		t.Fatalf("Failed to connect to QUIC server: %v", err)
	}
	defer func() {
		if err := conn.CloseWithError(0, "test complete"); err != nil {
			t.Logf("Error closing connection: %v", err)
		}
	}()

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("Failed to open QUIC stream: %v", err)
	}
	defer stream.Close()

	testParams := struct {
		Type     common.TestType `json:"type"`
		Size     common.TestSize `json:"size"`
		Duration int             `json:"duration"`
	}{
		Type:     common.QUICTest,
		Size:     common.SmallTest,
		Duration: 1,
	}

	if err := json.NewEncoder(stream).Encode(testParams); err != nil {
		t.Fatalf("Failed to send test parameters: %v", err)
	}

	var ack map[string]string
	if err := json.NewDecoder(stream).Decode(&ack); err != nil {
		t.Fatalf("Failed to receive acknowledgment: %v", err)
	}

	if ack["status"] != "ready" {
		t.Errorf("Unexpected acknowledgment: %v", ack)
	}

	packet := struct {
		Timestamp int64  `json:"timestamp"`
		Data      []byte `json:"data"`
		End       bool   `json:"end"`
	}{
		Timestamp: time.Now().UnixNano(),
		Data:      make([]byte, 1024),
		End:       false,
	}

	if err := json.NewEncoder(stream).Encode(packet); err != nil {
		t.Fatalf("Failed to send test packet: %v", err)
	}

	var ackPacket struct {
		Received  int64 `json:"received"`
		Timestamp int64 `json:"timestamp"`
	}

	if err := json.NewDecoder(stream).Decode(&ackPacket); err != nil {
		t.Fatalf("Failed to receive ack packet: %v", err)
	}

	endPacket := struct {
		Timestamp int64  `json:"timestamp"`
		Data      []byte `json:"data"`
		End       bool   `json:"end"`
	}{
		Timestamp: time.Now().UnixNano(),
		Data:      nil,
		End:       true,
	}

	if err := json.NewEncoder(stream).Encode(endPacket); err != nil {
		t.Fatalf("Failed to send end packet: %v", err)
	}

	var result common.TestResult
	if err := json.NewDecoder(stream).Decode(&result); err != nil {
		t.Fatalf("Failed to receive test result: %v", err)
	}

	if result.Type != common.QUICTest {
		t.Errorf("Unexpected test type: %s", result.Type)
	}

	if result.BytesReceived < 1024 {
		t.Errorf("Expected at least 1024 bytes received, got %d", result.BytesReceived)
	}
}

func TestInvalidQUICTestType(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer func() {
		if err := s.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	time.Sleep(100 * time.Millisecond)

	addr := s.quicListener.Addr().String()

	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"netsplain-quic"},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(ctx, addr, tlsConfig, nil)
	if err != nil {
		t.Fatalf("Failed to connect to QUIC server: %v", err)
	}
	defer func() {
		if err := conn.CloseWithError(0, "test complete"); err != nil {
			t.Logf("Error closing connection: %v", err)
		}
	}()

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("Failed to open QUIC stream: %v", err)
	}
	defer stream.Close()

	testParams := struct {
		Type     common.TestType `json:"type"`
		Size     common.TestSize `json:"size"`
		Duration int             `json:"duration"`
	}{
		Type:     common.TCPTest,
		Size:     common.SmallTest,
		Duration: 1,
	}

	if err := json.NewEncoder(stream).Encode(testParams); err != nil {
		t.Fatalf("Failed to send test parameters: %v", err)
	}

	var ack map[string]string
	err = json.NewDecoder(stream).Decode(&ack)

	if err == nil {
		t.Error("Expected error when sending invalid test type, but got none")
	}
}
