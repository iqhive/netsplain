//go:build !windows

package pcap

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// GetStats must retain packet and byte totals after Stop flushes the buffer
// and closes the file.
func TestGetStatsReportsTotalsAfterStop(t *testing.T) {
	tempFile := filepath.Join(t.TempDir(), "totals.pcap")

	pc, err := NewPacketCapture(CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	})
	if err != nil {
		t.Fatalf("NewPacketCapture: %v", err)
	}

	if err := pc.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	const packets = 25
	payload := make([]byte, 64)
	for i := 0; i < packets; i++ {
		if err := pc.CapturePacket(payload, time.Now()); err != nil {
			t.Fatalf("CapturePacket %d: %v", i, err)
		}
	}

	if err := pc.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	gotPackets, gotBytes := pc.GetStats()
	if gotPackets != packets {
		t.Errorf("GetStats packets after Stop = %d, want %d", gotPackets, packets)
	}

	stat, err := os.Stat(tempFile)
	if err != nil {
		t.Fatalf("stat output file: %v", err)
	}
	if int64(gotBytes) != stat.Size() {
		t.Errorf("GetStats bytes after Stop = %d, want on-disk size %d", gotBytes, stat.Size())
	}
	if gotBytes <= pcapFileHeaderSize {
		t.Errorf("GetStats bytes after Stop = %d, want more than the file header (%d)", gotBytes, pcapFileHeaderSize)
	}

	againPackets, againBytes := pc.GetStats()
	if againPackets != gotPackets || againBytes != gotBytes {
		t.Errorf("GetStats is not stable across calls: (%d,%d) then (%d,%d)",
			gotPackets, gotBytes, againPackets, againBytes)
	}
}

// TestGetStatsZeroBeforeStart pins the never-started case: no file, no
// packets, and no panic.
func TestGetStatsZeroBeforeStart(t *testing.T) {
	pc, err := NewPacketCapture(CaptureConfig{
		OutputFile: filepath.Join(t.TempDir(), "never.pcap"),
	})
	if err != nil {
		t.Fatalf("NewPacketCapture: %v", err)
	}

	packets, bytes := pc.GetStats()
	if packets != 0 || bytes != 0 {
		t.Errorf("GetStats before Start = (%d, %d), want (0, 0)", packets, bytes)
	}
}

// TestGetStatsCountsOnlyWrittenPackets proves the size cap does not inflate
// the reported count: packets dropped because the file is full were never
// written and must not be counted as captured.
func TestGetStatsCountsOnlyWrittenPackets(t *testing.T) {
	tempFile := filepath.Join(t.TempDir(), "capped-totals.pcap")

	pc, err := NewPacketCapture(CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 100,
		MaxFileSize:    1024,
	})
	if err != nil {
		t.Fatalf("NewPacketCapture: %v", err)
	}
	if err := pc.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	packet := make([]byte, 256)
	for i := 0; i < 100; i++ {
		if err := pc.CapturePacket(packet, time.Now()); err != nil {
			t.Fatalf("CapturePacket %d: %v", i, err)
		}
	}
	if err := pc.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	counted, bytes := pc.GetStats()
	if counted >= 100 {
		t.Errorf("GetStats counted %d packets, want fewer than the 100 offered (the cap dropped some)", counted)
	}
	if counted == 0 {
		t.Error("GetStats counted 0 packets, but the cap allows several through")
	}

	stat, err := os.Stat(tempFile)
	if err != nil {
		t.Fatalf("stat output file: %v", err)
	}
	if int64(bytes) != stat.Size() {
		t.Errorf("counted bytes %d != on-disk size %d", bytes, stat.Size())
	}
}

// TestCapturePacketAfterStopIsRejected guards the counter's integrity: a
// packet offered after Stop must error and must not change the totals.
func TestCapturePacketAfterStopIsRejected(t *testing.T) {
	tempFile := filepath.Join(t.TempDir(), "afterstop.pcap")

	pc, err := NewPacketCapture(CaptureConfig{
		OutputFile:     tempFile,
		RingBufferSize: 10,
		MaxFileSize:    1024 * 1024,
	})
	if err != nil {
		t.Fatalf("NewPacketCapture: %v", err)
	}
	if err := pc.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := pc.CapturePacket([]byte("one"), time.Now()); err != nil {
		t.Fatalf("CapturePacket: %v", err)
	}
	if err := pc.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	beforePackets, beforeBytes := pc.GetStats()

	if err := pc.CapturePacket([]byte("two"), time.Now()); err == nil {
		t.Error("CapturePacket after Stop should return an error")
	}

	afterPackets, afterBytes := pc.GetStats()
	if afterPackets != beforePackets || afterBytes != beforeBytes {
		t.Errorf("totals changed after a rejected packet: (%d,%d) -> (%d,%d)",
			beforePackets, beforeBytes, afterPackets, afterBytes)
	}
}

// GetStats must count what was captured since Start also while the capture
// runs, whether or not the packets have left the ring buffer.
func TestGetStatsWhileActive(t *testing.T) {
	pc, err := NewPacketCapture(CaptureConfig{
		OutputFile:     filepath.Join(t.TempDir(), "active.pcap"),
		RingBufferSize: 2000,
		MaxFileSize:    10 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5500; i++ {
		if err := pc.CapturePacket(make([]byte, 64), time.Now()); err != nil {
			t.Fatal(err)
		}
		// The buffer is written out and emptied every 1000 packets.
		if i%250 == 0 {
			if got, _ := pc.GetStats(); got != i {
				t.Errorf("GetStats after %d packets counts %d", i, got)
			}
		}
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if got, _ := pc.GetStats(); got != 5500 {
		t.Errorf("GetStats after Stop counts %d packets, want 5500", got)
	}
}
