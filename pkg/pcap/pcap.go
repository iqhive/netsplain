package pcap

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/iqhive/iqlog"
)

type CaptureConfig struct {
	OutputFile     string
	Filter         string
	RingBufferSize int
	MaxFileSize    int64
	// Peer is the host or IP the captured traffic flows to. When set, the
	// live capture opens the interface the kernel routes that peer through
	// (loopback for one of this host's own addresses) instead of the first
	// interface it finds.
	Peer string
	// Listen is the address a server listens on, 0.0.0.0 or :: for all of
	// them. When set, the live capture reads every interface its clients can
	// come in by (see listensEverywhere), as an Ethernet capture.
	Listen string
	// Rotation, when set, writes a ring of segment files in Rotation.Dir
	// instead of OutputFile, and MaxFileSize does not apply (see rotate.go).
	Rotation *RotationConfig
	// SnapLen is how many bytes of each packet are kept (0 = FullSnapLen).
	// A shorter one (HeaderSnapLen) records headers only: the file keeps
	// every packet's original length, and the analyzers read payload sizes
	// from it (TCPPayloadLen), so only the payload bytes are lost.
	SnapLen int
}

// snapLen is the configured snapshot length, FullSnapLen when unset.
func (c CaptureConfig) snapLen() int {
	if c.SnapLen <= 0 || c.SnapLen > FullSnapLen {
		return FullSnapLen
	}
	return c.SnapLen
}

type PacketCapture struct {
	config CaptureConfig
	// writer encodes records into batch, which writes them to file (the
	// output file, or the open segment of a rotating capture; nil between
	// segments).
	writer *pcapgo.Writer
	// batch groups complete capture records into a single file write.
	batch recordBatch
	file  *os.File
	// ring is the rotating output when config.Rotation is set.
	ring *segmentRing
	// pinRing is ring for Pin, which does not wait for the mutex: a server's
	// connections pin before they close, and a write can take seconds.
	pinRing    atomic.Pointer[segmentRing]
	maintained bool
	remote     func(*os.File) bool // whether a file is on a network drive
	ringBuffer []CapturedPacket
	bufferIdx  int
	mutex      sync.RWMutex
	active     bool
	// linkType is written into the file header; the live capture sets it
	// from the device it opened (a raw-IP tunnel or PPP device is not
	// Ethernet, and a wrong header makes the file undissectable).
	linkType layers.LinkType
	// writtenBytes tracks the size of the output file so the configured
	// MaxFileSize cap is actually enforced; without it a long capture grows
	// without bound and can exhaust the disk. A rotating capture counts
	// every segment it wrote, evicted ones included.
	writtenBytes int64
	fileFull     bool
	// capturedPackets counts packets written to the output file independently
	// of ring slots, which are cleared during Stop.
	capturedPackets int64
	outage          outage
}

// outage is a time in which packets could not be written, as on a full disk.
type outage struct {
	// failed is when a write last failed, zero when none has.
	failed time.Time
	lost   int64
}

// outageEnd is how long writes have to work until an outage is over. A disk
// that is about full takes some of them.
const outageEnd = time.Minute

// FullSnapLen is the default snapshot length, written into the pcap file
// header by Start and used by the live capture to open its device, so
// packets fed to analyzers and written to the file are not truncated.
const FullSnapLen = 65536

// HeaderSnapLen retains Ethernet with two VLAN tags, IPv6 and maximum TCP
// options, plus initial payload bytes. Headers-only capture limits copying
// of TSO/GRO super-segments while preserving metadata needed by analyzers.
// --pcap-full-packets selects complete packet payloads.
const HeaderSnapLen = 128

// SnapLenFor is the snapshot length of a client or server capture:
// headers only unless full (--pcap-full-packets) asks for whole packets.
// Headers carry everything the analyzers need, since every record keeps
// the packet's original length (see TCPPayloadLen); whole packets are for
// inspecting payloads, at a large CPU and disk cost on fast links.
func SnapLenFor(full bool) int {
	if full {
		return FullSnapLen
	}
	return HeaderSnapLen
}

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
	// Length is len(Data); 0 marks an empty ring slot.
	Length int
	// OrigLength is the packet's length on the wire, more than Length when
	// the snapshot length cut it short. The pcap record keeps it, so a
	// truncated capture still says how big every packet was.
	OrigLength int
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
		linkType:   layers.LinkTypeEthernet,
		remote:     isRemote,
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

	pc.batch.reset()
	switch {
	case pc.config.Rotation != nil:

		ring, err := openSegmentRing(*pc.config.Rotation)
		if err != nil {
			return err
		}
		pc.ring = ring
		pc.pinRing.Store(ring)
		pc.writtenBytes = 0

	default:

		file, err := os.OpenFile(pc.config.OutputFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|os.O_APPEND, 0o666)
		if err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		if err := pc.beginFile(file); err != nil {
			file.Close()
			return err
		}
		pc.writtenBytes = pcapFileHeaderSize
	}

	pc.active = true
	pc.fileFull = false
	pc.capturedPackets = 0
	pc.outage = outage{}
	if pc.ring != nil {
		pc.ring.startMaintenance(pc.syncRing)
		pc.maintained = true
	}

	return nil
}

// beginFile makes file the output and queues its pcap file header.
func (pc *PacketCapture) beginFile(file *os.File) error {
	pc.batch.reset()
	pc.batch.flush = nil
	if pc.remote(file) {
		pc.batch.flush = flush
	}
	writer := pcapgo.NewWriter(&pc.batch)
	if err := writer.WriteFileHeader(uint32(pc.config.snapLen()), pc.linkType); err != nil {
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
	err := pc.commitBatch()
	if cerr := pc.file.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("failed to close capture file: %w", cerr)
		pc.writeFailed(err, 0)
		// Over NFS it can take until now that the volume turns out to be full.
		// The next segment needs as much as this one. Full ones differ by less
		// than an eighth.
		if pc.ring != nil && pc.active && isDiskFull(cerr) {
			pc.ring.makeRoom(share{pc.ring.cur.bytes * 7 / 8, 1})
		}
	}
	pc.file = nil
	pc.writer = nil
	return err
}

// commitBatch writes the batched records to the output file (mutex held).
// Records that could not be written are lost, so they leave the totals too.
// A rotating capture first deletes old segments when the volume is full.
func (pc *PacketCapture) commitBatch() error {
	packets, size := pc.batch.packets, int64(pc.batch.size())
	if size == 0 {
		return nil
	}
	ring := pc.ring
	var err error
	switch ring {
	case nil:
		err = pc.batch.commit(pc.file)
	default:
		err = ring.fit(share{size, 0}, 0, math.MaxInt, func() error {
			if err := pc.batch.commit(pc.file); err != nil {
				return err
			}
			ring.use(share{wholeBlocks(ring.cur.bytes) - wholeBlocks(ring.onDisk.bytes), 0})
			return nil
		})
	}
	switch {
	case err != nil:
		pc.batch.empty()
		pc.capturedPackets -= packets
		pc.writtenBytes -= size
		pc.writeFailed(err, packets)
	case time.Since(pc.outage.failed) > outageEnd:
		pc.endOutage()
	}
	if ring == nil {
		return err
	}
	switch err {
	case nil:
		ring.onDisk = ring.cur
	default:
		ring.cur = ring.onDisk
		ring.full = isDiskFull(err)
	}
	ring.publish(false)
	return err
}

// writeFailed counts packets that are lost because the output cannot be
// written, and says so when it begins (mutex held).
func (pc *PacketCapture) writeFailed(err error, lost int64) {
	if pc.outage.failed.IsZero() {
		iqlog.Warnf("Packet capture: cannot write, so packets are lost: %v", err)
	}
	pc.outage.failed = time.Now()
	pc.outage.lost += lost
}

// endOutage says how many packets an outage took, if there was one (mutex
// held).
func (pc *PacketCapture) endOutage() {
	if !pc.outage.failed.IsZero() {
		iqlog.Warnf("Packet capture: lost %d packets while it could not write", pc.outage.lost)
		pc.outage = outage{}
	}
}

// Stop stops recording and closes the capture output.
func (pc *PacketCapture) Stop() error {
	pc.mutex.RLock()
	ring, active, maintained := pc.ring, pc.active, pc.maintained
	pc.mutex.RUnlock()
	if ring != nil && active {
		ring.stopMaintenance(maintained)
	}

	pc.mutex.Lock()
	if !pc.active {
		pc.mutex.Unlock()
		return nil
	}

	flushErr := pc.flushRingBuffer()
	pc.active = false
	var closeErr error
	switch {
	case pc.ring != nil:
		closeErr = pc.closeSegment()

	default:
		closeErr = pc.endFile()
	}
	if flushErr != nil {
		pc.outage.lost += pc.buffered()
	}
	pc.endOutage()
	pc.file = nil
	pc.writer = nil
	pc.maintained = false
	pc.mutex.Unlock()

	var indexErr error
	if ring != nil {
		indexErr = ring.maintain(true)
	}

	switch {
	case flushErr != nil:
		return fmt.Errorf("failed to flush ring buffer: %w", flushErr)
	case closeErr != nil:
		return closeErr
	case indexErr != nil:
		return fmt.Errorf("failed to write capture index: %w", indexErr)
	}
	return nil
}

// closeSegment closes the open segment of a rotating capture (mutex held).
func (pc *PacketCapture) closeSegment() error {
	if pc.ring == nil || pc.ring.cur.seg == nil {
		return nil
	}
	err := pc.endFile()
	pc.ring.publish(true)
	return err
}

// openSegment opens the next segment of a rotating capture for a packet
// stamped ts (mutex held). A name that is taken is passed over, and a full volume
// is treated as in commitBatch.
func (pc *PacketCapture) openSegment(ts time.Time) error {
	r := pc.ring
	err := r.fit(share{pcapFileHeaderSize, 1}, 0, math.MaxInt, func() error {
		for {
			err := pc.createSegment(r.segmentPath(r.seq + 1))
			if err == nil {
				r.use(share{wholeBlocks(pcapFileHeaderSize), 1})
			}
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			r.seq++
		}
	})
	if err != nil {
		err = fmt.Errorf("failed to create capture segment: %w", err)
		pc.writeFailed(err, 0)
		return err
	}
	r.seq++
	r.opened(&segment{path: pc.file.Name(), seq: r.seq, first: ts, last: ts, bytes: pcapFileHeaderSize, open: true}, ts)
	pc.writtenBytes += pcapFileHeaderSize
	return nil
}

// createSegment creates a segment file and makes it the output (mutex held).
// O_EXCL refuses a name that exists, a planted symlink included. It is not
// opened for appending: Windows would then refuse to cut a torn record off it
// (see recordBatch.commit).
func (pc *PacketCapture) createSegment(path string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pc.beginFile(file); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	return nil
}

// syncRing is the rotating capture's periodic flush, run by the
// maintenance goroutine: it writes the buffered packets (so a quiet capture
// is on disk and in the index within syncInterval) and closes a segment
// whose first packet is RotateInterval old.
func (pc *PacketCapture) syncRing(now time.Time) {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()
	if !pc.active || pc.ring == nil {
		return
	}
	_ = pc.flushRingBuffer()
	if pc.file != nil {
		_ = pc.commitBatch()
	}
	if c := pc.ring.cur; c.seg != nil && c.packets > 0 && now.Sub(c.first) >= pc.ring.cfg.RotateInterval {
		_ = pc.closeSegment()
	}
}

// Pin keeps the segments of a rotating capture that hold packets between
// from and to out of the ring's eviction (see rotate.go). source says whom the
// reason concerns, such as a client: when there are too many pins, whoever has
// the most loses the first. It is "" when nobody else can ask for pins. Pin
// reports whether the capture rotates; on a single-file capture it does nothing.
func (pc *PacketCapture) Pin(from, to time.Time, class PinClass, reason, source string) bool {
	ring := pc.pinRing.Load()
	if ring == nil {
		return false
	}
	ring.pin(from, to, class, pinned{reason: reason, source: source})
	return true
}

// Sync writes every buffered packet to disk and returns this capture's own
// files that hold packets, oldest first (a rotating capture's retained
// segments, the open one included, or the output file), so the run's
// capture can be analyzed while it is still open. The post-run analysis
// reads them before Stop, because Stop's final budget pass may evict the
// run's segments. It returns nil for a capture that is not running.
func (pc *PacketCapture) Sync() ([]string, error) {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()
	if !pc.active {
		return nil, nil
	}
	err := pc.flushRingBuffer()
	if pc.file != nil {
		if cerr := pc.commitBatch(); cerr != nil && err == nil {
			err = cerr
		}
	}

	if pc.ring != nil {
		return pc.ring.ownPaths(), err
	}
	if pc.file == nil {
		return nil, err
	}
	return []string{pc.config.OutputFile}, err
}

// RingSummary describes a rotating capture's segments and index, also
// after Stop; it is nil for a single-file capture.
func (pc *PacketCapture) RingSummary() *RingSummary {
	pc.mutex.RLock()
	ring := pc.ring
	pc.mutex.RUnlock()
	if ring == nil {
		return nil
	}
	return ring.summary()
}

// CapturePacket records a copy of data. Callers that hand over a slice they
// will not touch again can use capturePacketOwned and skip the copy.
func (pc *PacketCapture) CapturePacket(data []byte, timestamp time.Time) error {
	owned := make([]byte, len(data))
	copy(owned, data)
	return pc.capturePacketOwned(owned, timestamp, len(data))
}

// capturePacketOwned records data, which becomes owned by the ring buffer;
// origLen is the packet's length on the wire (len(data) or more).
func (pc *PacketCapture) capturePacketOwned(data []byte, timestamp time.Time, origLen int) error {
	pc.mutex.Lock()
	defer pc.mutex.Unlock()

	if !pc.active {
		return fmt.Errorf("packet capture not active")
	}

	if pc.fileFull {
		return nil
	}

	if origLen < len(data) {
		origLen = len(data)
	}
	if pc.ringBuffer[pc.bufferIdx].Length > 0 {
		pc.outage.lost++ // it waited until now for a file to go to
	}
	pc.ringBuffer[pc.bufferIdx] = CapturedPacket{
		// Of time.Now, only the wall clock's reading can be compared with
		// the kernel's timestamps.
		Timestamp:  timestamp.Round(0),
		Data:       data,
		Length:     len(data),
		OrigLength: origLen,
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

func (pc *PacketCapture) flushRingBuffer() error {
	if pc.ring == nil && pc.writer == nil {
		return fmt.Errorf("pcap writer not initialized")
	}

	for i := 0; i < len(pc.ringBuffer); i++ {
		idx := (pc.bufferIdx + i) % len(pc.ringBuffer)
		packet := pc.ringBuffer[idx]

		if packet.Length == 0 {
			continue
		}

		recordSize := pcapRecordHeaderSize + int64(len(packet.Data))
		switch {
		case pc.ring != nil:

			if pc.ring.needsRoll(packet.Timestamp, recordSize) {
				if err := pc.closeSegment(); err != nil {
					return fmt.Errorf("failed to close capture segment: %w", err)
				}
			}
			if pc.ring.cur.seg == nil {
				if err := pc.openSegment(packet.Timestamp); err != nil {
					return err
				}
			}

		case pc.writtenBytes+recordSize > pc.config.MaxFileSize:

			pc.fileFull = true
			return nil
		}

		origLen := packet.OrigLength
		if origLen < packet.Length {
			origLen = packet.Length
		}
		captureInfo := gopacket.CaptureInfo{
			Timestamp:     packet.Timestamp,
			CaptureLength: packet.Length,
			Length:        origLen,
		}

		if err := pc.writer.WritePacket(captureInfo, packet.Data); err != nil {
			return fmt.Errorf("failed to write packet: %w", err)
		}
		pc.batch.packets++
		pc.writtenBytes += recordSize
		pc.capturedPackets++
		if pc.ring != nil {
			pc.ring.noteWritten(packet.Timestamp, recordSize)
		}

		pc.ringBuffer[idx] = CapturedPacket{}

		if pc.batch.size() >= pcapWriteBufferSize {
			if err := pc.commitBatch(); err != nil {
				return fmt.Errorf("failed to write packet: %w", err)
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

// GetStats reports packet and byte totals. The bytes are the logical file
// size, since buffered writes can lag on disk. While the capture is active
// the packets include those still in the ring buffer, which are not in the
// file size yet.
func (pc *PacketCapture) GetStats() (int, int64) {
	pc.mutex.RLock()
	defer pc.mutex.RUnlock()

	packets := pc.capturedPackets
	if pc.active {
		packets += pc.buffered()
	}
	return int(packets), pc.writtenBytes
}

// buffered returns how many packets wait to be written (mutex held).
func (pc *PacketCapture) buffered() int64 {
	var waiting int64
	for _, packet := range pc.ringBuffer {
		if packet.Length > 0 {
			waiting++
		}
	}
	return waiting
}

// recordBatch holds complete pcap records until they can be written together.
// A failed partial write is truncated to the previous batch boundary.
type recordBatch struct {
	buf []byte
	// packets is how many records buf holds.
	packets int64
	// committed is how much of the current file is on disk.
	committed int64
	// flush is set for a file on a network drive, where a write can succeed
	// although there is no room for it. Without asking, only closing the file would
	// say so, and there would be a hole in it by then.
	flush func(*os.File) error
}

func (b *recordBatch) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *recordBatch) size() int { return len(b.buf) }

// reset starts a new file.
func (b *recordBatch) reset() {
	b.empty()
	b.committed = 0
}

// empty forgets the batched records.
func (b *recordBatch) empty() {
	b.buf = b.buf[:0]
	b.packets = 0
}

// flush waits until the server of a network drive has all that was written to f.
// Opening the file with O_SYNC would not do: SMB on Linux loses some errors then.
// Where a file system has no flush, the write must be good enough.
func flush(f *os.File) error {
	err := f.Sync()
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTTY) {
		return nil
	}
	return err
}

// commit writes the batch to f. On a write error f is cut back to the last
// whole record, where the next commit continues, and the batch stays. Without the
// cut the next write would never return over NFS on Linux, which goes on trying to
// write what the server had no room for.
func (b *recordBatch) commit(f *os.File) error {
	if len(b.buf) == 0 {
		return nil
	}
	if f == nil {
		return fmt.Errorf("capture file not open")
	}
	n, err := f.Write(b.buf)
	if err == nil && b.flush != nil {
		err = b.flush(f)
	}
	if err != nil {
		_ = f.Truncate(b.committed)
		_, _ = f.Seek(b.committed, io.SeekStart)
		if b.flush != nil {
			_ = b.flush(f) // over SMB the cut brings out the same error once more
		}
		return err
	}
	b.committed += int64(n)
	b.empty()
	if cap(b.buf) > 4*pcapWriteBufferSize {
		b.buf = nil
	}
	return nil
}
