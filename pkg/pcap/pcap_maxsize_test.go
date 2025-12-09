//go:build !windows

package pcap

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Packet capture must enforce MaxFileSize to bound disk use.
func TestPacketCaptureEnforcesMaxFileSize(t *testing.T) {
	tempFile := filepath.Join(t.TempDir(), "capped.pcap")

	config := CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 100,
		MaxFileSize:    1024,
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	if err := pc.Start(); err != nil {
		t.Fatalf("Failed to start PacketCapture: %v", err)
	}

	packet := make([]byte, 256)
	for i := 0; i < 100; i++ {
		if err := pc.CapturePacket(packet, time.Now()); err != nil {
			t.Fatalf("CapturePacket failed: %v", err)
		}
	}

	if err := pc.Stop(); err != nil {
		t.Fatalf("Failed to stop PacketCapture: %v", err)
	}

	stat, err := os.Stat(tempFile)
	if err != nil {
		t.Fatalf("Failed to stat output file: %v", err)
	}

	if stat.Size() > config.MaxFileSize {
		t.Errorf("output file size %d exceeds MaxFileSize %d", stat.Size(), config.MaxFileSize)
	}

	if stat.Size() <= pcapFileHeaderSize {
		t.Errorf("output file size %d suggests nothing was written", stat.Size())
	}

	if !pc.fileFull {
		t.Error("capture should report fileFull once the size cap is reached")
	}
}

// Reject negative capture ring and file-size configuration values.
func TestNewPacketCaptureNegativeConfig(t *testing.T) {
	pc, err := NewPacketCapture(CaptureConfig{
		OutputFile:     filepath.Join(t.TempDir(), "neg.pcap"),
		RingBufferSize: -5,
		MaxFileSize:    -1,
	})
	if err != nil {
		t.Fatalf("NewPacketCapture with negative config failed: %v", err)
	}
	if pc.config.RingBufferSize != 10000 {
		t.Errorf("expected default RingBufferSize 10000, got %d", pc.config.RingBufferSize)
	}
	if pc.config.MaxFileSize != 100*1024*1024 {
		t.Errorf("expected default MaxFileSize 100MB, got %d", pc.config.MaxFileSize)
	}
}
