// Package pcap manages packet capture and packet observations.
package pcap

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

type CaptureConfig struct {
	OutputFile     string
	Filter         string
	RingBufferSize int
	MaxFileSize    int64
}

type PacketCapture struct {
	config     CaptureConfig
	writer     *pcapgo.Writer
	file       *os.File
	ringBuffer []CapturedPacket
	bufferIdx  int
	mutex      sync.RWMutex
	startTime  time.Time
	active     bool
}

type CapturedPacket struct {
	Timestamp time.Time
	Data      []byte
	Length    int
}

// NewPacketCapture allocates the capture buffer. A zero buffer size or file size selects the corresponding default.
func NewPacketCapture(config CaptureConfig) (*PacketCapture, error) {
	if config.RingBufferSize == 0 {
		config.RingBufferSize = 10000
	}
	if config.MaxFileSize == 0 {
		config.MaxFileSize = 100 * 1024 * 1024
	}

	pc := &PacketCapture{
		config:     config,
		ringBuffer: make([]CapturedPacket, config.RingBufferSize),
		startTime:  time.Now(),
	}

	return pc, nil
}

// Start starts recording packets and returns an error if the capture is already active.
func (pc *PacketCapture) Start() error {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()

	if pc.active {
		return fmt.Errorf("packet capture already active")
	}

	file, err := os.Create(pc.config.OutputFile)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}

	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65536, 1); err != nil {
		file.Close()
		return fmt.Errorf("failed to write pcap header: %w", err)
	}

	pc.file = file
	pc.writer = writer
	pc.active = true
	pc.startTime = time.Now()

	return nil
}

// Stop stops recording and closes the capture output.
func (pc *PacketCapture) Stop() error {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()

	if !pc.active {
		return nil
	}

	if err := pc.flushRingBuffer(); err != nil {
		return fmt.Errorf("failed to flush ring buffer: %w", err)
	}

	if pc.file != nil {
		pc.file.Close()
		pc.file = nil
	}

	pc.writer = nil
	pc.active = false

	return nil
}

func (pc *PacketCapture) CapturePacket(data []byte, timestamp time.Time) error {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()

	if !pc.active {
		return fmt.Errorf("packet capture not active")
	}

	alignedTimestamp := pc.alignTimestamp(timestamp)

	packet := CapturedPacket{
		Timestamp: alignedTimestamp,
		Data:      make([]byte, len(data)),
		Length:    len(data),
	}
	copy(packet.Data, data)

	pc.ringBuffer[pc.bufferIdx] = packet
	pc.bufferIdx = (pc.bufferIdx + 1) % len(pc.ringBuffer)

	if pc.bufferIdx%1000 == 0 {
		return pc.flushRingBuffer()
	}

	return nil
}

func (pc *PacketCapture) alignTimestamp(timestamp time.Time) time.Time {
	testPhaseOffset := timestamp.Sub(pc.startTime)
	return pc.startTime.Add(testPhaseOffset)
}

func (pc *PacketCapture) flushRingBuffer() error {
	if pc.writer == nil {
		return fmt.Errorf("pcap writer not initialized")
	}

	for i := 0; i < len(pc.ringBuffer); i++ {
		idx := (pc.bufferIdx + i) % len(pc.ringBuffer)
		packet := pc.ringBuffer[idx]

		if packet.Length == 0 {
			continue
		}

		captureInfo := gopacket.CaptureInfo{
			Timestamp:     packet.Timestamp,
			CaptureLength: packet.Length,
			Length:        packet.Length,
		}

		if err := pc.writer.WritePacket(captureInfo, packet.Data); err != nil {
			return fmt.Errorf("failed to write packet: %w", err)
		}

		pc.ringBuffer[idx] = CapturedPacket{}
	}

	return nil
}

// IsActive reports whether the capture has started and is accepting packets.
func (pc *PacketCapture) IsActive() bool {
	pc.mutex.RLock()
	defer pc.mutex.RUnlock()
	return pc.active
}

func (pc *PacketCapture) GetStats() (int, int64) {
	pc.mutex.RLock()
	defer pc.mutex.RUnlock()

	packetCount := 0
	for _, packet := range pc.ringBuffer {
		if packet.Length > 0 {
			packetCount++
		}
	}

	var fileSize int64
	if pc.file != nil {
		if stat, err := pc.file.Stat(); err == nil {
			fileSize = stat.Size()
		}
	}

	return packetCount, fileSize
}
