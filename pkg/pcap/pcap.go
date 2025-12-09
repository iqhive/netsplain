package pcap

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type CaptureConfig struct {
	OutputFile     string
	Filter         string
	RingBufferSize int
	MaxFileSize    int64

	Peer string
}

type PacketCapture struct {
	config CaptureConfig
	writer *pcapgo.Writer

	batch      recordBatch
	file       *os.File
	ringBuffer []CapturedPacket
	bufferIdx  int
	mutex      sync.RWMutex
	startTime  time.Time
	active     bool

	linkType layers.LinkType

	writtenBytes int64
	fileFull     bool

	capturedPackets int64
}

const captureSnapLen = 65536

// pcapFileHeaderSize is the size of the pcap file header written by Start.
const pcapFileHeaderSize int64 = 24

// pcapRecordHeaderSize is the per-packet pcap record header size.
const pcapRecordHeaderSize int64 = 16

// pcapWriteBufferSize is the size of the buffered writer in front of the
// capture file.
const pcapWriteBufferSize = 1 << 20

type CapturedPacket struct {
	Timestamp time.Time
	Data      []byte
	Length    int
}

// NewPacketCapture allocates the capture buffer. A zero buffer size or file size selects the corresponding default.
func NewPacketCapture(config CaptureConfig) (*PacketCapture, error) {
	if config.RingBufferSize <= 0 {
		config.RingBufferSize = 10000
	}
	if config.MaxFileSize <= 0 {
		config.MaxFileSize = 100 * 1024 * 1024
	}

	pc := &PacketCapture{
		config:     config,
		ringBuffer: make([]CapturedPacket, config.RingBufferSize),
		startTime:  time.Now(),
		linkType:   layers.LinkTypeEthernet,
	}

	return pc, nil
}

// SetLinkType sets the link type recorded in the capture file header. It
// must be called before Start.
func (pc *PacketCapture) SetLinkType(linkType layers.LinkType) {
	pc.mutex.Lock()
	pc.linkType = linkType
	pc.mutex.Unlock()
}

// Start starts recording packets and returns an error if the capture is already active.
func (pc *PacketCapture) Start() error {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()

	if pc.active {
		return fmt.Errorf("packet capture already active")
	}

	file, err := os.OpenFile(pc.config.OutputFile, os.O_CREATE|os.O_TRUNC|os.O_APPEND|os.O_WRONLY, 0o666)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}

	if err := pc.beginFile(file); err != nil {
		file.Close()
		return err
	}
	pc.active = true
	pc.startTime = time.Now()
	pc.writtenBytes = pcapFileHeaderSize
	pc.fileFull = false
	pc.capturedPackets = 0

	return nil
}

// beginFile makes file the output and queues its pcap file header.
func (pc *PacketCapture) beginFile(file *os.File) error {
	pc.batch.reset()
	writer := pcapgo.NewWriter(&pc.batch)
	if err := writer.WriteFileHeader(captureSnapLen, pc.linkType); err != nil {
		return fmt.Errorf("failed to write pcap header: %w", err)
	}

	if err := pc.batch.commit(file); err != nil {
		return fmt.Errorf("failed to write pcap header: %w", err)
	}
	pc.file = file
	pc.writer = writer
	return nil
}

// endFile writes what is batched for the output file and closes it.
func (pc *PacketCapture) endFile() error {
	if pc.file == nil {
		return nil
	}
	err := pc.batch.commit(pc.file)
	if cerr := pc.file.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("failed to close capture file: %w", cerr)
	}
	pc.file = nil
	pc.writer = nil
	return err
}

// Stop stops recording and closes the capture output.
func (pc *PacketCapture) Stop() error {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()

	if !pc.active {
		return nil
	}

	flushErr := pc.flushRingBuffer()
	closeErr := pc.endFile()
	pc.active = false

	if flushErr != nil {
		return fmt.Errorf("failed to flush ring buffer: %w", flushErr)
	}
	if closeErr != nil {
		return closeErr
	}
	return nil
}

func (pc *PacketCapture) CapturePacket(data []byte, timestamp time.Time) error {
	owned := make([]byte, len(data))
	copy(owned, data)
	return pc.capturePacketOwned(owned, timestamp)
}

func (pc *PacketCapture) capturePacketOwned(data []byte, timestamp time.Time) error {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()

	if !pc.active {
		return fmt.Errorf("packet capture not active")
	}

	if pc.fileFull {
		return nil
	}

	pc.ringBuffer[pc.bufferIdx] = CapturedPacket{
		Timestamp: pc.alignTimestamp(timestamp),
		Data:      data,
		Length:    len(data),
	}
	pc.bufferIdx = (pc.bufferIdx + 1) % len(pc.ringBuffer)

	if pc.bufferIdx%1000 == 0 {
		return pc.flushRingBuffer()
	}

	return nil
}

// FileFull reports whether the output file has reached MaxFileSize.
func (pc *PacketCapture) FileFull() bool {
	pc.mutex.RLock()
	defer pc.mutex.RUnlock()
	return pc.fileFull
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

		recordSize := pcapRecordHeaderSize + int64(len(packet.Data))
		if pc.writtenBytes+recordSize > pc.config.MaxFileSize {
			pc.fileFull = true
			return nil
		}

		captureInfo := gopacket.CaptureInfo{
			Timestamp:     packet.Timestamp,
			CaptureLength: packet.Length,
			Length:        packet.Length,
		}

		if err := pc.writer.WritePacket(captureInfo, packet.Data); err != nil {
			return fmt.Errorf("failed to write packet: %w", err)
		}
		pc.writtenBytes += recordSize
		pc.capturedPackets++

		pc.ringBuffer[idx] = CapturedPacket{}
		if pc.batch.size() >= pcapWriteBufferSize {
			if err := pc.batch.commit(pc.file); err != nil {
				return err
			}
		}
	}

	return nil
}

// IsActive reports whether the capture has started and is accepting packets.
func (pc *PacketCapture) IsActive() bool {
	pc.mutex.RLock()
	defer pc.mutex.RUnlock()
	return pc.active
}

// GetStats reports packet and byte totals. After Stop it returns cumulative
// counters. While active it includes unflushed ring contents and uses the
// logical file size, since buffered writes can lag on disk.
func (pc *PacketCapture) GetStats() (int, int64) {
	pc.mutex.RLock()
	defer pc.mutex.RUnlock()

	if !pc.active {
		return int(pc.capturedPackets), pc.writtenBytes
	}

	packetCount := 0
	for _, packet := range pc.ringBuffer {
		if packet.Length > 0 {
			packetCount++
		}
	}

	return packetCount, pc.writtenBytes
}

// recordBatch holds complete pcap records until they can be written together.
// A failed partial write is truncated to the previous batch boundary.
type recordBatch struct {
	buf []byte
	// committed is how much of the current file is on disk.
	committed int64
}

func (b *recordBatch) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *recordBatch) size() int { return len(b.buf) }

// reset starts a new file.
func (b *recordBatch) reset() {
	b.buf = b.buf[:0]
	b.committed = 0
}

// commit writes the batch to f. On a write error the batch is dropped and
// f is truncated back to the last whole record (f is opened O_APPEND, so
// later commits continue from there).
func (b *recordBatch) commit(f *os.File) error {
	if len(b.buf) == 0 {
		return nil
	}
	if f == nil {
		b.buf = b.buf[:0]
		return fmt.Errorf("capture file not open")
	}
	n, err := f.Write(b.buf)
	if err != nil {
		if n > 0 {
			_ = f.Truncate(b.committed)
		}
		b.buf = b.buf[:0]
		return err
	}
	b.committed += int64(n)
	switch {
	case cap(b.buf) > 4*pcapWriteBufferSize:

		b.buf = nil

	default:
		b.buf = b.buf[:0]
	}
	return nil
}
