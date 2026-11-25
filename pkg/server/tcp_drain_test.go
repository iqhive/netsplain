package server

import (
	"bytes"
	"encoding/json"
	"math"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
)

func TestTCPDrainsFinalPayload(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start measurement server: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Stop(); err != nil {
			t.Errorf("stop server: %v", err)
		}
	})
	c, err := net.DialTCP("tcp", nil, s.tcpListener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("connect to TCP listener: %v", err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatalf("set TCP deadline: %v", err)
	}
	if err := json.NewEncoder(c).Encode(map[string]interface{}{"type": "tcp", "size": "large", "duration": 1, "upload-eof": true}); err != nil {
		t.Fatalf("send upload request: %v", err)
	}
	var ack map[string]string
	if err := json.NewDecoder(c).Decode(&ack); err != nil {
		t.Fatalf("read server acknowledgement: %v", err)
	}
	data := bytes.Repeat([]byte{7}, 64*1024)
	if _, err := c.Write(data); err != nil {
		t.Fatalf("write upload payload: %v", err)
	}
	// Send the final payload after the nominal measurement interval.
	time.Sleep(1100 * time.Millisecond)
	if _, err := c.Write(data); err != nil {
		t.Fatalf("write upload payload: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("finish TCP upload: %v", err)
	}
	var result common.TestResult
	if err := json.NewDecoder(c).Decode(&result); err != nil {
		t.Fatalf("read upload result: %v", err)
	}
	if result.BytesReceived != int64(2*len(data)) {
		t.Fatalf("lost final payload: received %d, want %d", result.BytesReceived, 2*len(data))
	}
}

func TestParallelTCPAggregate(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start measurement server: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Stop(); err != nil {
			t.Errorf("stop server: %v", err)
		}
	})
	port := s.tcpListener.Addr().(*net.TCPAddr).Port
	c := client.NewClient("127.0.0.1", port, 0, 0, 0, 53, "127.0.0.1", false, false, true, false, false, nil)
	result, err := c.RunTCPTest(common.TCPTestParams{Size: common.LargeTest, Parallel: 2, Duration: 1, BufferSize: 128})
	if err != nil {
		t.Fatalf("measure TCP throughput: %v", err)
	}
	if result.BytesSent != result.BytesReceived {
		t.Fatalf("upload not drained: %d sent %d received", result.BytesSent, result.BytesReceived)
	}
	expected := float64(result.BytesSent) * 8 / result.Duration / 1000000

	if math.Abs(result.MeanThroughput-expected) > expected*.02 {
		t.Fatalf("aggregate rate %f want %f", result.MeanThroughput, expected)
	}
}
