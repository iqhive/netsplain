//go:build !windows

package pcap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"
)

func TestNewPacketCapture(t *testing.T) {
	config := CaptureConfig{
		OutputFile:     "/tmp/test.pcap",
		Filter:         "tcp port 80",
		RingBufferSize: 1000,
		MaxFileSize:    1024 * 1024,
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	if pc.config.RingBufferSize != 1000 {
		t.Errorf("Expected RingBufferSize 1000, got %d", pc.config.RingBufferSize)
	}

	if len(pc.ringBuffer) != 1000 {
		t.Errorf("Expected ring buffer length 1000, got %d", len(pc.ringBuffer))
	}
}

func TestPacketCaptureStartStop(t *testing.T) {
	tempFile := "/tmp/test_capture.pcap"
	defer os.Remove(tempFile)

	config := CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 100,
		MaxFileSize:    1024 * 1024,
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	if pc.IsActive() {
		t.Error("PacketCapture should not be active initially")
	}

	err = pc.Start()
	if err != nil {
		t.Fatalf("Failed to start PacketCapture: %v", err)
	}

	if !pc.IsActive() {
		t.Error("PacketCapture should be active after Start()")
	}

	err = pc.Stop()
	if err != nil {
		t.Fatalf("Failed to stop PacketCapture: %v", err)
	}

	if pc.IsActive() {
		t.Error("PacketCapture should not be active after Stop()")
	}
}

func TestCapturePacket(t *testing.T) {
	tempFile := "/tmp/test_packet.pcap"
	defer os.Remove(tempFile)

	config := CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	err = pc.Start()
	if err != nil {
		t.Fatalf("Failed to start PacketCapture: %v", err)
	}
	defer func() {
		if err := pc.Stop(); err != nil {
			t.Errorf("Failed to stop PacketCapture: %v", err)
		}
	}()

	testData := []byte("test packet data")
	timestamp := time.Now()

	err = pc.CapturePacket(testData, timestamp)
	if err != nil {
		t.Fatalf("Failed to capture packet: %v", err)
	}

	packetCount, _ := pc.GetStats()
	if packetCount != 1 {
		t.Errorf("Expected packet count 1, got %d", packetCount)
	}
}

func TestTimestampAlignment(t *testing.T) {
	tempFile := "/tmp/test_timestamp.pcap"
	defer os.Remove(tempFile)

	config := CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	startTime := pc.startTime
	testTime := startTime.Add(5 * time.Second)

	alignedTime := pc.alignTimestamp(testTime)
	expectedOffset := testTime.Sub(startTime)
	actualOffset := alignedTime.Sub(startTime)

	if actualOffset != expectedOffset {
		t.Errorf("Timestamp alignment failed: expected offset %v, got %v", expectedOffset, actualOffset)
	}
}

func TestGenerateAutoFilter(t *testing.T) {
	tests := []struct {
		name         string
		tcpPort      int
		udpPort      int
		quicPort     int
		serverAddr   string
		enabledTests []string
		expected     string
	}{
		{
			name:         "TCP only",
			tcpPort:      5001,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"tcp"},
			expected:     "tcp port 5001",
		},
		{
			name:         "UDP only",
			tcpPort:      0,
			udpPort:      5002,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"udp"},
			expected:     "udp port 5002",
		},
		{
			name:         "QUIC only",
			tcpPort:      0,
			udpPort:      0,
			quicPort:     5003,
			serverAddr:   "",
			enabledTests: []string{"quic"},
			expected:     "udp port 5003",
		},
		{
			name:         "TCP and UDP",
			tcpPort:      5001,
			udpPort:      5002,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"tcp", "udp"},
			expected:     "tcp port 5001 or udp port 5002",
		},
		{
			name:         "With server address",
			tcpPort:      5001,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "192.168.1.1",
			enabledTests: []string{"tcp"},
			expected:     "(tcp port 5001) and (host 192.168.1.1)",
		},
		{
			name:         "No enabled tests",
			tcpPort:      0,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{},
			expected:     "tcp or udp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GenerateAutoFilter(tt.tcpPort, tt.udpPort, tt.quicPort, tt.serverAddr, tt.enabledTests)
			if result != tt.expected {
				t.Errorf("GenerateAutoFilter() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestDefaultConfig(t *testing.T) {
	config := CaptureConfig{
		OutputFile: "/tmp/test_default.pcap",
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	if pc.config.RingBufferSize != 10000 {
		t.Errorf("Expected default RingBufferSize 10000, got %d", pc.config.RingBufferSize)
	}

	expectedMaxSize := int64(100 * 1024 * 1024)
	if pc.config.MaxFileSize != expectedMaxSize {
		t.Errorf("Expected default MaxFileSize %d, got %d", expectedMaxSize, pc.config.MaxFileSize)
	}
}

// Stop must release the file and mark the capture inactive before returning
// any flush error.
func TestPacketCaptureStopReleasesFileOnFlushError(t *testing.T) {
	config := CaptureConfig{
		OutputFile:     filepath.Join(t.TempDir(), "flush-error.pcap"),
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}
	if err := pc.Start(); err != nil {
		t.Fatalf("Failed to start PacketCapture: %v", err)
	}

	if err := pc.CapturePacket([]byte("pending packet"), time.Now()); err != nil {
		t.Fatalf("Failed to capture packet: %v", err)
	}
	if err := pc.file.Close(); err != nil {
		t.Fatalf("Failed to close file out from under the capture: %v", err)
	}

	err = pc.Stop()
	if err == nil {
		t.Fatal("Stop() returned nil although the ring buffer flush failed")
	}
	if pc.IsActive() {
		t.Error("capture still active after Stop() with a flush error")
	}
	if pc.file != nil {
		t.Error("output file handle not released after Stop() with a flush error")
	}
	if pc.writer != nil {
		t.Error("writer not released after Stop() with a flush error")
	}

	if err := pc.Stop(); err != nil {
		t.Errorf("second Stop() returned %v, want nil", err)
	}
	if err := pc.CapturePacket([]byte("late"), time.Now()); err == nil {
		t.Error("CapturePacket succeeded on a stopped capture")
	}
}

func TestPacketCaptureFileHeaderSnapLen(t *testing.T) {
	tempFile := filepath.Join(t.TempDir(), "snaplen.pcap")

	pc, err := NewPacketCapture(CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	})
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}
	if err := pc.Start(); err != nil {
		t.Fatalf("Failed to start PacketCapture: %v", err)
	}
	if err := pc.Stop(); err != nil {
		t.Fatalf("Failed to stop PacketCapture: %v", err)
	}

	f, err := os.Open(tempFile)
	if err != nil {
		t.Fatalf("Failed to open capture file: %v", err)
	}
	defer f.Close()

	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("Failed to read pcap header: %v", err)
	}
	if captureSnapLen != 65536 {
		t.Fatalf("captureSnapLen = %d, want 65536", captureSnapLen)
	}
	if got := r.Snaplen(); got != captureSnapLen {
		t.Fatalf("file header snaplen = %d, want %d", got, captureSnapLen)
	}
}

func TestRecordBatchCommitFailureKeepsRecordBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.pcap")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var b recordBatch
	b.Write([]byte("whole"))
	if err := b.commit(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	b.Write([]byte("lost"))
	if err := b.commit(f); err == nil {
		t.Fatal("commit to a closed file succeeded")
	}
	if b.size() != 0 || b.committed != 5 {
		t.Fatalf("after failure: %d buffered, %d committed", b.size(), b.committed)
	}
	if data, _ := os.ReadFile(path); string(data) != "whole" {
		t.Fatalf("file holds %q", data)
	}
}
