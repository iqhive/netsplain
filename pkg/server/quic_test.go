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
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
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

	testParams := common.QUICTestParams{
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

func TestQUICSessionRouting(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start QUIC server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"netsplain-quic"}} //nolint:gosec // test server
	dial := func(t *testing.T) quic.Stream {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		t.Cleanup(cancel)
		sess, err := quic.DialAddr(ctx, s.quicListener.Addr().String(), tlsConf, nil)
		if err != nil {
			t.Fatalf("dial quic: %v", err)
		}
		t.Cleanup(func() { _ = sess.CloseWithError(0, "done") })
		stream, err := sess.OpenStreamSync(ctx)
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		return stream
	}

	t.Run("throughput", func(t *testing.T) {
		stream := dial(t)
		enc := json.NewEncoder(stream)
		dec := json.NewDecoder(stream)
		_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := enc.Encode(map[string]interface{}{"type": "quic", "size": "small", "duration": 5}); err != nil {
			t.Fatal(err)
		}
		var ack map[string]string
		if err := dec.Decode(&ack); err != nil || ack["status"] != "ready" {
			t.Fatalf("ack: %v %v", ack, err)
		}
		data := make([]byte, 1000)
		if err := enc.Encode(map[string]interface{}{"timestamp": time.Now().UnixNano(), "data": data}); err != nil {
			t.Fatal(err)
		}
		var a struct {
			Received int64 `json:"received"`
		}
		if err := dec.Decode(&a); err != nil || a.Received == 0 {
			t.Fatalf("data ack: %+v %v", a, err)
		}
		if err := enc.Encode(map[string]bool{"end": true}); err != nil {
			t.Fatal(err)
		}
		var result common.TestResult
		if err := dec.Decode(&result); err != nil {
			t.Fatalf("result: %v", err)
		}
		if result.BytesReceived != int64(len(data)) || result.PacketsReceived != 1 {
			t.Fatalf("server result bytes=%d packets=%d, want %d/1", result.BytesReceived, result.PacketsReceived, len(data))
		}
		if result.Size != common.SmallTest {
			t.Fatalf("server result size = %q, want the requested small", result.Size)
		}
	})

	t.Run("echo", func(t *testing.T) {
		stream := dial(t)
		enc := json.NewEncoder(stream)
		dec := json.NewDecoder(stream)
		_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := enc.Encode(map[string]interface{}{"type": common.QUICTest, "mode": "echo"}); err != nil {
			t.Fatal(err)
		}
		var ack map[string]string
		if err := dec.Decode(&ack); err != nil || ack["status"] != "ready" {
			t.Fatalf("ack: %v %v", ack, err)
		}
		if err := enc.Encode(map[string]int64{"timestamp": 12345}); err != nil {
			t.Fatal(err)
		}
		var resp struct {
			Received  int64 `json:"received"`
			Timestamp int64 `json:"timestamp"`
		}
		if err := dec.Decode(&resp); err != nil || resp.Timestamp != 12345 || resp.Received == 0 {
			t.Fatalf("echo: %+v %v", resp, err)
		}
	})
}
