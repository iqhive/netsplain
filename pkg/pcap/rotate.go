package pcap

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
)

// PinClass ranks why a segment is pinned. A higher class outlives a lower
// one when the pinned budget overflows.
type PinClass int

const (
	PinNone PinClass = iota
	// PinLoss: per-connection evidence showed loss or a stall
	// (retransmissions, RTOs, out-of-order arrivals, host drops).
	PinLoss
	// PinInvestigation: an investigation ran or a problem detector fired
	// (an investigation trial on the server, a run with problems on the
	// client).
	PinInvestigation
)

func (c PinClass) String() string {
	switch c {
	case PinLoss:
		return "loss"
	case PinInvestigation:
		return "investigation"
	}
	return ""
}

func parsePinClass(s string) PinClass {
	switch s {
	case "loss":
		return PinLoss
	case "investigation":
		return PinInvestigation
	}
	return PinNone
}

// RotationConfig turns a capture into a rotating set of segments (see the
// design notes above). Zero fields take DefaultServerRotation's values.
type RotationConfig struct {
	// Dir is where segments and the index go (default: os.TempDir()).
	Dir string
	// Prefix names this kind of capture ("netsplain_server_"); the budget
	// covers every segment in Dir with this prefix.
	Prefix string
	// SegmentBytes is the size at which a segment is closed.
	SegmentBytes int64
	// BudgetBytes bounds all segments of the prefix together.
	BudgetBytes int64
	// PinnedBudgetBytes bounds the pinned segments.
	PinnedBudgetBytes int64
	// RotateInterval closes a segment whose first packet is this old.
	RotateInterval time.Duration
}

// DefaultServerRotation is the server's automatic capture ring: a busy
// server fills 32 MB in seconds, so 256 MB keeps the last few minutes of
// tests plus up to 128 MB of pinned evidence.
func DefaultServerRotation() RotationConfig {
	return RotationConfig{
		Prefix:            "netsplain_server_",
		SegmentBytes:      32 << 20,
		BudgetBytes:       256 << 20,
		PinnedBudgetBytes: 128 << 20,
		RotateInterval:    5 * time.Minute,
	}
}

// DefaultClientRotation is a client family's automatic capture ring. The
// budget spans runs, so a run with a problem keeps up to 64 MB of pinned
// evidence while ordinary runs replace each other.
func DefaultClientRotation() RotationConfig {
	return RotationConfig{
		Prefix:            "netsplain_client_",
		SegmentBytes:      16 << 20,
		BudgetBytes:       128 << 20,
		PinnedBudgetBytes: 64 << 20,
		RotateInterval:    5 * time.Minute,
	}
}

const (
	// minSegmentBytes keeps a misconfigured segment size from turning
	// every packet into a file.
	minSegmentBytes int64 = 1024
	// syncInterval is how often the maintenance goroutine flushes
	// buffered packets and rolls segments by age.
	syncInterval = 2 * time.Second
	// heartbeatInterval is how often a live capture rewrites its index
	// even when nothing changed, so other runs see it is alive.
	heartbeatInterval = 30 * time.Minute
	// staleSetAge is when an unclosed set whose index was not refreshed
	// counts as abandoned (its writer crashed) and is adopted.
	staleSetAge = 3 * time.Hour
	// pinMargin widens every pin: packet timestamps come from the kernel,
	// pin intervals from the caller's clock reads around a connection.
	pinMargin = 2 * time.Second
	// maxPendingPins bounds the pins kept for segments not yet written.
	maxPendingPins = 4096
	// legacyCaptureKeep bounds the number of single-file automatic captures
	// retained before ring-budget eviction.
	legacyCaptureKeep = 3
	// maxIndexBytes bounds the index files read back from the directory.
	maxIndexBytes = 8 << 20
	// indexSuffix ends every index file name.
	indexSuffix = ".index.json"
	// ringIndexVersion is RingIndex.Version.
	ringIndexVersion = 1
)

// normalized fills zero fields from the server defaults and clamps the
// sizes so the ring always has room for its open segment.
func (c RotationConfig) normalized() RotationConfig {
	def := DefaultServerRotation()
	if c.Dir == "" {
		c.Dir = os.TempDir()
	}
	if c.Prefix == "" {
		c.Prefix = "netsplain_capture_"
	}
	if c.SegmentBytes <= 0 {
		c.SegmentBytes = def.SegmentBytes
	}
	if c.SegmentBytes < minSegmentBytes {
		c.SegmentBytes = minSegmentBytes
	}
	if c.BudgetBytes <= 0 {
		c.BudgetBytes = def.BudgetBytes
	}
	if c.BudgetBytes < 2*c.SegmentBytes {
		c.BudgetBytes = 2 * c.SegmentBytes
	}
	if c.PinnedBudgetBytes <= 0 {
		c.PinnedBudgetBytes = c.BudgetBytes / 2
	}
	if c.PinnedBudgetBytes > c.BudgetBytes-c.SegmentBytes {
		c.PinnedBudgetBytes = c.BudgetBytes - c.SegmentBytes
	}
	if c.RotateInterval <= 0 {
		c.RotateInterval = def.RotateInterval
	}
	return c
}

// RingIndex is the JSON index written next to a set's segments.
type RingIndex struct {
	Version int    `json:"version"`
	Set     string `json:"set"`
	Prefix  string `json:"prefix"`
	// PID is the writing process; Closed is set when its capture stopped.
	PID     int       `json:"pid"`
	Started time.Time `json:"started"`
	Updated time.Time `json:"updated"`
	Closed  bool      `json:"closed"`

	SegmentBytes          int64 `json:"segment_bytes"`
	BudgetBytes           int64 `json:"budget_bytes"`
	PinnedBudgetBytes     int64 `json:"pinned_budget_bytes"`
	RotateIntervalSeconds int64 `json:"rotate_interval_seconds"`

	// Segments are the set's retained segments, oldest first.
	Segments []IndexSegment `json:"segments"`
	// EvictedSegments/EvictedBytes count what the ring deleted while this
	// set was being written (of any set of the prefix).
	EvictedSegments int   `json:"evicted_segments,omitempty"`
	EvictedBytes    int64 `json:"evicted_bytes,omitempty"`
}

// IndexSegment is one segment in a RingIndex.
type IndexSegment struct {
	File        string    `json:"file"`
	Seq         int       `json:"seq"`
	FirstPacket time.Time `json:"first_packet"`
	LastPacket  time.Time `json:"last_packet"`
	Bytes       int64     `json:"bytes"`
	Packets     int64     `json:"packets"`
	Open        bool      `json:"open,omitempty"`
	// Pinned is the pin class ("investigation", "loss"); PinReason the
	// first reason given for it.
	Pinned    string `json:"pinned,omitempty"`
	PinReason string `json:"pin_reason,omitempty"`
}

// RingSummary describes a rotating capture for the end-of-run message.
type RingSummary struct {
	Dir       string
	IndexPath string
	// Segments/Bytes/Packets are this capture's retained segments.
	Segments int
	Bytes    int64
	Packets  int64
	// Pinned/PinnedBytes are the pinned ones among them.
	Pinned      int
	PinnedBytes int64
	// Earlier is how many segments of earlier runs the ring still keeps.
	Earlier int
	// Evicted/EvictedBytes is what the ring deleted during this capture.
	Evicted      int
	EvictedBytes int64
	Config       RotationConfig
}

// segment is one segment file the ring accounts for.
type segment struct {
	path    string
	seq     int
	first   time.Time
	last    time.Time
	bytes   int64
	packets int64
	open    bool
	pin     PinClass
	reason  string
	// set is the earlier run's set the segment belongs to (nil for this
	// capture's own segments and for legacy files).
	set    *foreignSet
	legacy bool
}

// foreignSet is an adopted set of an earlier run; its index is rewritten
// when the ring evicts or unpins one of its segments.
type foreignSet struct {
	indexPath string
	index     RingIndex
	dirty     bool
}

type pendingPin struct {
	from, to time.Time
	class    PinClass
	reason   string
}

// segmentRing is the rotating output of a PacketCapture.
type segmentRing struct {
	cfg       RotationConfig
	setID     string
	indexPath string
	started   time.Time
	now       func() time.Time

	// Writer state, guarded by the owning PacketCapture's mutex: the open
	// segment and its running totals, published to mu-guarded fields at
	// the end of every flush and at roll-over.
	cur struct {
		seg            *segment
		first, last    time.Time
		bytes, packets int64
	}
	seq int

	mu      sync.Mutex
	segs    []*segment // retained, oldest first
	pins    []pendingPin
	foreign []*foreignSet
	evicted int
	evBytes int64
	dirty   bool
	closed  bool
	written time.Time // last own index write

	kick     chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
}

// ringClock is the ring's clock for the periodic sync and index stamps
// (packet timestamps decide everything else); tests freeze it. File ages
// are always judged against the wall clock, which is what stamps them.
var ringClock = time.Now

// openSegmentRing prepares a ring in cfg.Dir: prunes and adopts what
// earlier runs left, and creates this set's index (which also proves the
// directory is writable before any packet arrives).
func openSegmentRing(cfg RotationConfig) (*segmentRing, error) {
	cfg = cfg.normalized()
	r := &segmentRing{
		cfg:  cfg,
		now:  ringClock,
		kick: make(chan struct{}, 1),
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	r.started = r.now()

	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create capture directory: %w", err)
	}
	r.adoptEarlier()

	stamp := r.started.UTC().Format("20060102T150405Z")
	f, err := os.CreateTemp(cfg.Dir, cfg.Prefix+stamp+"-*"+indexSuffix)
	if err != nil {
		return nil, fmt.Errorf("failed to create capture index: %w", err)
	}
	r.indexPath = f.Name()
	r.setID = strings.TrimSuffix(filepath.Base(r.indexPath), indexSuffix)

	data, err := json.MarshalIndent(r.ownIndexLocked(r.started), "", "  ")
	if err == nil {
		_, err = f.Write(append(data, '\n'))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(r.indexPath)
		return nil, fmt.Errorf("failed to write capture index: %w", err)
	}
	r.written = r.started
	return r, nil
}

// startMaintenance runs the maintenance goroutine; sync flushes the
// capture's buffered packets and rolls an old segment.
func (r *segmentRing) startMaintenance(sync func(now time.Time)) {
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(syncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-ticker.C:
				sync(r.now())
			case <-r.kick:
			}
			r.maintain(false)
		}
	}()
}

// stopMaintenance stops the maintenance goroutine and waits for it. It is
// safe to call more than once and when it never started.
func (r *segmentRing) stopMaintenance(started bool) {
	r.stopOnce.Do(func() { close(r.stop) })
	if started {
		<-r.done
	}
}

// signal wakes the maintenance goroutine without blocking.
func (r *segmentRing) signal() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// segmentPath names segment seq of this set.
func (r *segmentRing) segmentPath(seq int) string {
	return filepath.Join(r.cfg.Dir, fmt.Sprintf("%s_%06d.pcap", r.setID, seq))
}

// needsRoll reports whether a record of size recordSize stamped ts must go
// to a new segment. A segment always takes at least one packet, so a
// packet larger than SegmentBytes still gets written.
func (r *segmentRing) needsRoll(ts time.Time, recordSize int64) bool {
	c := &r.cur
	if c.seg == nil || c.packets == 0 {
		return false
	}
	return c.bytes+recordSize > r.cfg.SegmentBytes || ts.Sub(c.first) >= r.cfg.RotateInterval
}

// opened registers a newly created segment file as the open segment.
func (r *segmentRing) opened(seg *segment, ts time.Time) {
	r.cur.seg = seg
	r.cur.first, r.cur.last = ts, ts
	r.cur.bytes = pcapFileHeaderSize
	r.cur.packets = 0
	r.mu.Lock()
	r.segs = append(r.segs, seg)
	r.dirty = true
	r.mu.Unlock()
}

// noteWritten accounts a record written to the open segment.
func (r *segmentRing) noteWritten(ts time.Time, recordSize int64) {
	c := &r.cur
	if c.packets == 0 || ts.Before(c.first) {
		c.first = ts
	}
	if ts.After(c.last) {
		c.last = ts
	}
	c.bytes += recordSize
	c.packets++
}

// publish copies the writer's totals into the open segment and applies
// pending pins to it; closing marks it closed. It runs at the end of every
// flush, so the segment list is never more than one flush behind.
func (r *segmentRing) publish(closing bool) {
	c := &r.cur
	seg := c.seg
	if seg == nil {
		return
	}
	r.mu.Lock()
	if seg.packets != c.packets {
		r.dirty = true
	}
	seg.first, seg.last = c.first, c.last
	seg.bytes, seg.packets = c.bytes, c.packets
	if closing {
		seg.open = false
		r.dirty = true
	}
	for _, p := range r.pins {
		r.applyPin(seg, p)
	}

	kept := r.pins[:0]
	for _, p := range r.pins {
		if !p.to.Before(seg.first) {
			kept = append(kept, p)
		}
	}
	r.pins = kept
	r.mu.Unlock()
	if closing {
		c.seg = nil
		r.signal()
	}
}

// applyPin pins seg when it holds packets inside p (mu held).
func (r *segmentRing) applyPin(seg *segment, p pendingPin) {
	if seg.packets == 0 || seg.first.After(p.to) || seg.last.Before(p.from) {
		return
	}
	if p.class > seg.pin {
		seg.pin, seg.reason = p.class, p.reason
		r.dirty = true
	}
}

// pin records an interval to keep (see Pin).
func (r *segmentRing) pin(from, to time.Time, class PinClass, reason string) {
	if class <= PinNone {
		return
	}
	if to.Before(from) {
		from, to = to, from
	}
	p := pendingPin{from: from.Add(-pinMargin), to: to.Add(pinMargin), class: class, reason: reason}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if len(r.pins) >= maxPendingPins {
		r.pins = r.pins[1:]
	}
	r.pins = append(r.pins, p)
	for _, seg := range r.segs {
		if seg.set == nil && !seg.legacy {
			r.applyPin(seg, p)
		}
	}
	r.signal()
}

// fileOp is a deletion or index write planned under mu and done outside it.
type fileOp struct {
	remove []string
	writes []indexWrite
	drop   []string // index files of sets with nothing left
}

type indexWrite struct {
	path  string
	index RingIndex
}

// maintain enforces the pinned budget and the total budget and refreshes
// the indexes. final also marks this capture's index closed (or removes
// it when the capture kept nothing).
func (r *segmentRing) maintain(final bool) {
	r.mu.Lock()
	ops := r.planLocked(final)
	r.mu.Unlock()
	for _, path := range ops.remove {
		switch err := os.Remove(path); {
		case err != nil && !os.IsNotExist(err):
			iqlog.Debugf("capture ring: could not remove %s: %v", path, err)

		default:
			iqlog.Debugf("capture ring: removed %s", path)
		}
	}
	for _, w := range ops.writes {
		if err := writeIndexFile(w.path, w.index); err != nil {
			iqlog.Debugf("capture ring: could not write index %s: %v", w.path, err)
		}
	}
	for _, path := range ops.drop {
		_ = os.Remove(path)
	}
}

func (r *segmentRing) planLocked(final bool) fileOp {
	var ops fileOp
	if final {
		r.closed = true
		r.pins = nil
	}

	// Pinned budget: drop the weakest, oldest closed pins first.
	var pinned int64
	for _, s := range r.segs {
		if s.pin > PinNone {
			pinned += s.bytes
		}
	}
	for pinned > r.cfg.PinnedBudgetBytes {
		var victim *segment
		for _, s := range r.segs {
			if s.pin == PinNone || s.open {
				continue
			}
			if victim == nil || s.pin < victim.pin {
				victim = s
			}
		}
		if victim == nil {
			break
		}
		iqlog.Debugf("capture ring: pinned budget exceeded, unpinning %s (%s: %s)", victim.path, victim.pin, victim.reason)
		pinned -= victim.bytes
		victim.pin, victim.reason = PinNone, ""
		r.markChanged(victim)
	}

	// Total budget: delete the oldest unpinned closed segments.
	var total int64
	for _, s := range r.segs {
		total += s.bytes
	}
	kept := r.segs[:0]
	for _, s := range r.segs {
		if total > r.cfg.BudgetBytes && s.pin == PinNone && !s.open {
			total -= s.bytes
			r.evicted++
			r.evBytes += s.bytes
			ops.remove = append(ops.remove, s.path)
			r.markChanged(s)
			continue
		}
		kept = append(kept, s)
	}
	for i := len(kept); i < len(r.segs); i++ {
		r.segs[i] = nil
	}
	r.segs = kept

	liveForeign := r.foreign[:0]
	for _, fs := range r.foreign {
		segs := r.segmentsOf(fs)
		if len(segs) == 0 {
			ops.drop = append(ops.drop, fs.indexPath)
			continue
		}
		if fs.dirty {
			fs.index.Segments = indexSegments(segs)
			fs.index.Updated = r.now()
			ops.writes = append(ops.writes, indexWrite{fs.indexPath, fs.index})
			fs.dirty = false
		}
		liveForeign = append(liveForeign, fs)
	}
	r.foreign = liveForeign

	now := r.now()
	switch {
	case final && len(r.segmentsOf(nil)) == 0:
		ops.drop = append(ops.drop, r.indexPath)
		r.dirty = false

	case r.dirty || final || now.Sub(r.written) >= heartbeatInterval:
		ops.writes = append(ops.writes, indexWrite{r.indexPath, r.ownIndexLocked(now)})
		r.dirty = false
		r.written = now
	}
	return ops
}

// markChanged flags the index that lists s for rewriting (mu held).
func (r *segmentRing) markChanged(s *segment) {
	switch {
	case s.set != nil:
		s.set.dirty = true
	case !s.legacy:
		r.dirty = true
	}
}

// segmentsOf returns the retained segments of fs, or this capture's own
// segments for a nil fs (mu held).
func (r *segmentRing) segmentsOf(fs *foreignSet) []*segment {
	var out []*segment
	for _, s := range r.segs {
		if s.legacy {
			continue
		}
		if s.set == fs {
			out = append(out, s)
		}
	}
	return out
}

// ownPaths lists this capture's retained segments that hold packets,
// oldest first, the open one included; earlier runs' segments and legacy
// files are not this capture's.
func (r *segmentRing) ownPaths() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, s := range r.segs {
		if s.set == nil && !s.legacy && s.packets > 0 {
			out = append(out, s.path)
		}
	}
	return out
}

func (r *segmentRing) ownIndexLocked(now time.Time) RingIndex {
	return RingIndex{
		Version:               ringIndexVersion,
		Set:                   r.setID,
		Prefix:                r.cfg.Prefix,
		PID:                   os.Getpid(),
		Started:               r.started,
		Updated:               now,
		Closed:                r.closed,
		SegmentBytes:          r.cfg.SegmentBytes,
		BudgetBytes:           r.cfg.BudgetBytes,
		PinnedBudgetBytes:     r.cfg.PinnedBudgetBytes,
		RotateIntervalSeconds: int64(r.cfg.RotateInterval / time.Second),
		Segments:              indexSegments(r.segmentsOf(nil)),
		EvictedSegments:       r.evicted,
		EvictedBytes:          r.evBytes,
	}
}

func indexSegments(segs []*segment) []IndexSegment {
	out := make([]IndexSegment, 0, len(segs))
	for _, s := range segs {
		out = append(out, IndexSegment{
			File:        filepath.Base(s.path),
			Seq:         s.seq,
			FirstPacket: s.first,
			LastPacket:  s.last,
			Bytes:       s.bytes,
			Packets:     s.packets,
			Open:        s.open,
			Pinned:      s.pin.String(),
			PinReason:   s.reason,
		})
	}
	return out
}

// summary describes the ring now.
func (r *segmentRing) summary() *RingSummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	sum := &RingSummary{Dir: r.cfg.Dir, IndexPath: r.indexPath, Evicted: r.evicted, EvictedBytes: r.evBytes, Config: r.cfg}
	for _, s := range r.segs {
		if s.set != nil || s.legacy {
			sum.Earlier++
			continue
		}
		sum.Segments++
		sum.Bytes += s.bytes
		sum.Packets += s.packets
		if s.pin > PinNone {
			sum.Pinned++
			sum.PinnedBytes += s.bytes
		}
	}
	return sum
}

// writeIndexFile replaces path with idx atomically: a crash leaves either
// the old index or the new one, never a torn file. The temp file is created
// O_EXCL with a random name, and rename replaces a planted symlink rather
// than writing through it.
func writeIndexFile(path string, idx RingIndex) error {
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// ReadRingIndex reads a capture index written by a rotating capture.
func ReadRingIndex(path string) (*RingIndex, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var idx RingIndex

	if err := json.NewDecoder(io.LimitReader(f, maxIndexBytes)).Decode(&idx); err != nil {
		return nil, err
	}
	return &idx, nil
}

// diskFile is a capture file found in the ring's directory.
type diskFile struct {
	path string
	seq  int
	size int64
	mod  time.Time
}

// isLegacyCaptureName matches the prefix followed by one or more decimal digits and ".pcap".
func isLegacyCaptureName(name, prefix string) bool {
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".pcap") {
		return false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".pcap")
	return mid != "" && strings.Trim(mid, "0123456789") == ""
}

// parseSegmentName splits <set>_<seq>.pcap; ok is false for other names.
func parseSegmentName(name, prefix string) (set string, seq int, ok bool) {
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".pcap") {
		return "", 0, false
	}
	base := strings.TrimSuffix(name, ".pcap")
	i := strings.LastIndexByte(base, '_')
	if i <= len(prefix) {
		return "", 0, false
	}
	digits := base[i+1:]
	if len(digits) < 6 || strings.Trim(digits, "0123456789") != "" {
		return "", 0, false
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return "", 0, false
	}
	return base[:i], n, true
}

// adoptEarlier prunes single-file captures to the keep-newest limit, adopts
// finished or abandoned sets into the ring and removes stale index temp
// files. Live sets of other processes are left alone. Errors only reduce
// adoption.
func (r *segmentRing) adoptEarlier() {
	entries, err := os.ReadDir(r.cfg.Dir)
	if err != nil {
		return
	}
	now := time.Now()
	prefix := r.cfg.Prefix
	indexes := map[string]string{}
	segFiles := map[string][]diskFile{}
	var legacy []diskFile
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || !ownedByCurrentUser(info) {
			continue
		}
		path := filepath.Join(r.cfg.Dir, name)
		switch {
		case strings.HasSuffix(name, indexSuffix):
			indexes[strings.TrimSuffix(name, indexSuffix)] = path
		case strings.HasSuffix(name, ".tmp") && strings.Contains(name, indexSuffix+"."):
			if now.Sub(info.ModTime()) > staleSetAge {
				_ = os.Remove(path)
			}
		case isLegacyCaptureName(name, prefix):
			legacy = append(legacy, diskFile{path: path, size: info.Size(), mod: info.ModTime()})
		default:
			if set, seq, ok := parseSegmentName(name, prefix); ok {
				segFiles[set] = append(segFiles[set], diskFile{path: path, seq: seq, size: info.Size(), mod: info.ModTime()})
			}
		}
	}

	sort.Slice(legacy, func(i, j int) bool { return legacy[i].mod.After(legacy[j].mod) })
	for i, f := range legacy {
		if i >= legacyCaptureKeep {
			if err := os.Remove(f.path); err == nil {
				iqlog.Debugf("Removed old automatic capture %s", f.path)
			}
			continue
		}
		r.segs = append(r.segs, &segment{path: f.path, first: f.mod, last: f.mod, bytes: f.size, legacy: true})
	}

	for set, indexPath := range indexes {
		info, err := os.Stat(indexPath)
		if err != nil {
			delete(segFiles, set)
			continue
		}
		idx, err := ReadRingIndex(indexPath)
		if err != nil {
			switch {
			case now.Sub(info.ModTime()) < staleSetAge:

				delete(segFiles, set)

			default:

				_ = os.Remove(indexPath)
			}
			continue
		}
		if setIsLive(idx, info.ModTime(), now) {
			delete(segFiles, set)
			continue
		}
		fs := &foreignSet{indexPath: indexPath, index: *idx}
		files := segFiles[set]
		delete(segFiles, set)
		listed := map[string]IndexSegment{}
		for _, s := range idx.Segments {
			listed[s.File] = s
		}
		for _, f := range files {
			seg := &segment{path: f.path, seq: f.seq, first: f.mod, last: f.mod, bytes: f.size, set: fs}
			if s, ok := listed[filepath.Base(f.path)]; ok {
				if !s.FirstPacket.IsZero() {
					seg.first, seg.last = s.FirstPacket, s.LastPacket
				}
				seg.packets = s.Packets
				seg.pin, seg.reason = parsePinClass(s.Pinned), s.PinReason
			}
			r.segs = append(r.segs, seg)
		}

		if len(listed) != len(files) || !idx.Closed {
			fs.index.Closed = true
			fs.dirty = true
		}
		r.foreign = append(r.foreign, fs)
	}

	for _, files := range segFiles {
		for _, f := range files {
			r.segs = append(r.segs, &segment{path: f.path, seq: f.seq, first: f.mod, last: f.mod, bytes: f.size, legacy: true})
		}
	}
	sort.SliceStable(r.segs, func(i, j int) bool {
		if !r.segs[i].first.Equal(r.segs[j].first) {
			return r.segs[i].first.Before(r.segs[j].first)
		}
		return r.segs[i].seq < r.segs[j].seq
	})
}

// setIsLive reports whether an index belongs to a capture that is still
// being written by another process.
func setIsLive(idx *RingIndex, modified, now time.Time) bool {
	if idx.Closed {
		return false
	}
	if alive, known := processAlive(idx.PID); known && !alive {
		return false
	}
	return now.Sub(modified) < staleSetAge
}
