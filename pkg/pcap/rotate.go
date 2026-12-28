package pcap

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iqhive/iqlog"
)

// PinClass ranks why a segment is pinned. When the pinned budget overflows, a
// higher class outlives a lower one, up to half the budget.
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

// RotationConfig turns a capture into a rotating set of segments ("Automatic
// capture" in FEATURES.md says what it keeps). Zero fields take
// DefaultServerRotation's values.
type RotationConfig struct {
	// Dir is where segments and the index go (default: os.TempDir()).
	Dir string
	// Prefix names this kind of capture ("netsplain_server_"); the budget
	// covers every segment in Dir with this prefix.
	Prefix string
	// SegmentBytes is the size at which a segment is closed. It is raised
	// for a budget that would take more than half of maxSegments.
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
	// growthInterval is how often the index is rewritten while nothing but
	// the open segment grows. With maxSegments entries it takes a megabyte.
	growthInterval = time.Minute
	// heartbeatInterval is how often a live capture rewrites its index
	// even when nothing changed, so other runs see it is alive where files
	// cannot be locked.
	heartbeatInterval = 30 * time.Minute
	// staleSetAge is when an unclosed set whose index was not refreshed
	// counts as abandoned there, and is adopted.
	staleSetAge = 3 * time.Hour
	// pinMargin widens every pin: packet timestamps come from the kernel,
	// pin intervals from the caller's clock reads around a connection.
	pinMargin = 2 * time.Second
	// maxPendingPins bounds the pins kept for segments not yet written.
	maxPendingPins = 4096
	// maxPinSources bounds the sources that a segment is pinned for in each
	// class.
	maxPinSources = 16
	// pinPause is how long pins keep what they have on a full volume where
	// others take the room that the ring makes (see yieldPinLocked).
	pinPause = 10 * time.Minute
	// maxYields is how often in a row pins give up segments for writes that find no
	// room where the volume shows some. A second time can help on ZFS, which needs more
	// than a write takes.
	maxYields = 4
	// lastIndexTries is how often segments go for the index at the stop, after which it
	// is not written again. ZFS can have taken more than fits, and need the room of the
	// first ones itself.
	lastIndexTries = 3
	// lateRoom is how long to wait for the room of a deleted file. ZFS shows it
	// after five seconds, and writing out the changes can take a while.
	lateRoom = 10 * time.Second
	// surelyPrompt is how often a volume has shown room at once when there is no use in
	// waiting for it while there is more to delete. A few times can be by chance.
	surelyPrompt = 4
	// blockSize is what the smallest file takes on most file systems.
	blockSize = 4 << 10
	// legacyCaptureKeep bounds the number of single-file automatic captures
	// retained before ring-budget eviction.
	legacyCaptureKeep = 3
	// maxSegments bounds the segments of a ring, whatever their size: a
	// server that sees a packet now and then closes a tiny one every
	// RotateInterval, for months. Half of them may be pinned. Each is an
	// entry of an index that is written whole at every change.
	maxSegments = 4096
	// maxIndexBytes bounds the index files read back from the directory. It
	// is far above what maxSegments entries take, because earlier versions
	// wrote an entry for every segment without a bound.
	maxIndexBytes = 64 << 20
	// indexSuffix ends every index file name.
	indexSuffix = ".index.json"
	// lockSuffix ends the name of the file that a capture holds as long as
	// it runs (see hold).
	lockSuffix = ".lock"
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
	if least := c.BudgetBytes / (maxSegments / 2); c.SegmentBytes < least {
		c.SegmentBytes = least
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
	// Pinned is the highest pin class ("investigation", "loss"); PinReason
	// the first reason given for it.
	Pinned    string `json:"pinned,omitempty"`
	PinReason string `json:"pin_reason,omitempty"`
	// LossReason is the reason for loss of a segment that is pinned for an
	// investigation too.
	LossReason string `json:"loss_reason,omitempty"`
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
	// pins say why it is kept, by class: one for each source, in the order
	// that they were given.
	pins [PinInvestigation + 1][]pinned
	// set is the earlier run's set the segment belongs to (nil for this
	// capture's own segments and for legacy files).
	set    *foreignSet
	legacy bool
	// gone is set once the ring has deleted the file.
	gone bool
}

// pinned says why a segment is kept.
type pinned struct {
	reason string
	source string // whose pin it is, "" when that is not known
}

// pin returns the highest class that the segment is pinned for.
func (s *segment) pin() PinClass {
	for class := PinInvestigation; class > PinNone; class-- {
		if len(s.pins[class]) > 0 {
			return class
		}
	}
	return PinNone
}

// holds returns how much counts for the budgets.
func (s *segment) holds() share { return share{s.bytes, 1} }

// takes returns how much of the volume the segment takes, in whole blocks.
func (s *segment) takes() share { return share{wholeBlocks(s.bytes), 1} }

// reason returns why the segment is pinned for a class, "" when it is not.
func (s *segment) reason(class PinClass) string {
	if len(s.pins[class]) == 0 {
		return ""
	}
	return s.pins[class][0].reason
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
	pinned
}

// segmentRing is the rotating output of a PacketCapture.
type segmentRing struct {
	cfg       RotationConfig
	setID     string
	indexPath string
	started   time.Time
	now       func() time.Time
	remote    func(*os.File) bool // whether a file is on a network drive

	// Writer state, guarded by the owning PacketCapture's mutex: the open
	// segment and its running totals. onDisk is cur as of the last write that
	// succeeded, and what the list of segments shows.
	cur, onDisk struct {
		seg            *segment
		first, last    time.Time
		bytes, packets int64
	}
	// full is set when the volume has no room for more of the open segment.
	full bool
	seq  int

	mu      sync.Mutex
	segs    []*segment // retained, oldest first
	pins    []pendingPin
	foreign []*foreignSet
	evicted int
	evBytes int64
	// dirty is set when the segments or their pins have changed since the
	// index was written, and grown when the open segment has.
	dirty, grown bool
	closed       bool
	written      time.Time // last own index write
	// used is what the segments have taken of the volume, in whole blocks.
	used share

	// short is set once the volume had no room for all that the ring may take. From
	// then on room is held while a segment is written, as it always is for an index, so
	// that the capture and its maintenance do not take the room that the other has made.
	// It guards what follows, and is taken before mu.
	short atomic.Bool
	room  sync.Mutex
	// made is the room that the ring has made by deleting segments, in whole blocks.
	// yields are when pins last gave up some of theirs for packets, and for the index.
	made   share
	yields [2]yield
	// late is set once the room of a deleted file did not show at once. patience is
	// how long to wait for it, and prompt how often it did show at once since a wait
	// last brought some.
	late     bool
	patience time.Duration
	prompt   int
	// indexRoom is when segments last went for this capture's index.
	indexRoom time.Time

	// lock shows other runs that this one is alive; nil without locks.
	lock *os.File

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
		cfg:      cfg,
		now:      ringClock,
		remote:   isRemote,
		patience: lateRoom,
		kick:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	r.started = r.now()

	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create capture directory: %w", err)
	}
	r.adoptEarlier()

	if err := r.fit(share{1, 2}, 0, 10, r.createSet); err != nil {
		return nil, fmt.Errorf("failed to create capture index: %w", err)
	}
	r.written = r.started
	r.signal() // earlier runs can have left more than there is room for
	return r, nil
}

// createSet names this capture's segments and creates their index.
func (r *segmentRing) createSet() (err error) {
	for range 10 {
		if err = r.createNamed(); !errors.Is(err, os.ErrExist) {
			break
		}
	}
	return err
}

// createNamed is createSet for one name, which can be taken. The lock comes
// first: an index whose lock nobody holds is that of a capture that has ended. In
// a shared directory others can only guess the name of the first. On a full volume
// the index cannot be read until there is room for it.
func (r *segmentRing) createNamed() error {
	lock, err := os.CreateTemp(r.cfg.Dir, r.cfg.Prefix+r.started.UTC().Format("20060102T150405Z")+"-*"+lockSuffix)
	if err != nil {
		return err
	}
	set := strings.TrimSuffix(lock.Name(), lockSuffix)
	r.setID, r.indexPath, r.lock = filepath.Base(set), set+indexSuffix, lock
	if !hold(lock) {
		r.releaseLock(true)
	}
	f, err := os.OpenFile(r.indexPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		r.releaseLock(true)
		return err
	}
	data, err := json.MarshalIndent(r.ownIndexLocked(r.started), "", "  ")
	if err == nil {
		_, err = f.Write(append(data, '\n'))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if isDiskFull(err) {
		err, r.dirty = nil, true
	}
	if err != nil {
		os.Remove(r.indexPath)
		r.releaseLock(true)
	}
	return err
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
				r.forgetGone()
			case <-r.kick:
			}
			_ = r.maintain(false) // what it cannot write is tried again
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

// use notes what the segments take more of the volume than before.
func (r *segmentRing) use(more share) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.used.add(more, 1)
}

// needsRoll reports whether a record of size recordSize stamped ts must go
// to a new segment. A segment always takes at least one packet, so a
// packet larger than SegmentBytes still gets written. One that the volume has no
// room for ends early, since makeRoom can only delete closed ones.
func (r *segmentRing) needsRoll(ts time.Time, recordSize int64) bool {
	c := &r.cur
	if c.seg == nil || c.packets == 0 {
		return false
	}
	return r.full || c.bytes+recordSize > r.cfg.SegmentBytes || ts.Sub(c.first) >= r.cfg.RotateInterval
}

// opened registers a newly created segment file as the open segment.
func (r *segmentRing) opened(seg *segment, ts time.Time) {
	r.cur.seg = seg
	r.cur.first, r.cur.last = ts, ts
	r.cur.bytes = pcapFileHeaderSize
	r.cur.packets = 0
	r.onDisk = r.cur
	r.full = false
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

// publish copies the totals of what is on disk into the open segment and applies
// pending pins to it; closing marks it closed. It runs after every write.
func (r *segmentRing) publish(closing bool) {
	c := &r.onDisk
	seg := c.seg
	if seg == nil {
		return
	}
	r.mu.Lock()
	if seg.packets != c.packets {
		r.grown = true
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
		r.cur.seg, c.seg = nil, nil
		r.signal()
	}
}

// applyPin pins seg when it holds packets inside p (mu held).
func (r *segmentRing) applyPin(seg *segment, p pendingPin) {
	if seg.packets == 0 || seg.first.After(p.to) || seg.last.Before(p.from) {
		return
	}
	pins := seg.pins[p.class]
	if len(pins) >= maxPinSources || slices.ContainsFunc(pins, func(k pinned) bool { return k.source == p.source }) {
		return
	}
	seg.pins[p.class] = append(pins, p.pinned)
	if len(pins) == 0 {
		r.dirty = true // the index has the first reason
	}
}

// wallTimes returns what the wall clock, which stamps the packets, showed
// between from and to. If it was set in that time, that is not what lies between
// the two but what follows from and what precedes to, for as long as it took.
func wallTimes(from, to time.Time, took time.Duration) []pendingPin {
	from, to = from.Round(0), to.Round(0)
	if took < 0 {
		from, to, took = to, from, -took
	}
	times := []pendingPin{{from: from, to: from.Add(took)}}
	if set := to.Sub(from) - took; set.Abs() > pinMargin {
		times = append(times, pendingPin{from: to.Add(-took), to: to})
	}
	return times
}

// pin records an interval to keep (see Pin).
func (r *segmentRing) pin(from, to time.Time, class PinClass, why pinned) {
	if class <= PinNone {
		return
	}
	if why.reason == "" {
		why.reason = class.String()
	}
	pins := wallTimes(from, to, to.Sub(from))
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	for _, p := range pins {
		p.from, p.to = p.from.Add(-pinMargin), p.to.Add(pinMargin)
		p.class, p.pinned = class, why
		if len(r.pins) >= maxPendingPins {
			r.pins = r.pins[1:]
		}
		r.pins = append(r.pins, p)
		for _, seg := range r.segs {
			if seg.set == nil && !seg.legacy {
				r.applyPin(seg, p)
			}
		}
	}
	r.signal()
}

// indexOps are the index changes planned under mu and done outside it.
type indexOps struct {
	writes []indexWrite
	drop   []string // index files of sets with nothing left
}

type indexWrite struct {
	path  string
	index RingIndex
	set   *foreignSet // whose index it is, nil for this capture's own
}

// maintain enforces the pinned budget and the total budget and refreshes
// the indexes. final also marks this capture's index closed (or removes
// it when the capture kept nothing). It returns why this capture's index could
// not be written.
func (r *segmentRing) maintain(final bool) error {
	most := r.cfg.BudgetBytes - r.cfg.SegmentBytes // the rest is for the open segment
	r.mu.Lock()
	if final {
		most = r.cfg.BudgetBytes
		r.closed = true
		r.pins = nil
	}
	r.unpinLocked(share{r.cfg.PinnedBudgetBytes, maxSegments / 2}, nil)
	r.mu.Unlock()
	r.evict(most)
	r.room.Lock()
	size, err := r.writeIndexes(final)
	if err == nil && size > 0 {
		r.yields[1].times = 0 // as in fit
	}
	r.room.Unlock()
	// An index goes to a new file first, and a full volume has no room for that.
	// Others can take what is deleted for it, so little goes at a time.
	tries := 1
	if final {
		tries = lastIndexTries
	}
	if now := r.now(); isDiskFull(err) && len(r.ownPaths()) > 0 && (final || now.Sub(r.indexRoom) >= growthInterval) {
		r.indexRoom = now
		err = r.fit(share{size, 1}, 1, tries, func() error {
			_, err := r.writeIndexes(final)
			return err
		})
	}
	if final {
		r.releaseLock(err == nil)
	}
	return err
}

// fit runs write, which takes size of the volume. That can be full: it can be
// smaller than the budget, or others fill it. Segments go then (see freeRoom for
// keep) and write runs again. Others can take the room that this makes, so it does
// so up to tries times. With nothing left to delete write runs once more all the
// same, because the capture and its maintenance both delete some.
func (r *segmentRing) fit(size share, keep, tries int, write func() error) error {
	if keep == 0 && !r.short.Load() {
		if err := write(); !isDiskFull(err) {
			return err
		}
	}
	r.room.Lock()
	defer r.room.Unlock()
	err := write()
	for need, waits := size, false; isDiskFull(err); {
		step := r.freeRoom(size, need, keep)
		waits = waits || step.owed
		err = write()
		switch {
		case !isDiskFull(err):
			continue
		case step.owed && !r.late:
			r.late = true
			continue // the next segment brings out the room of this one too (see removeAndEmpty)
		case waits && (!step.gone || step.owed && r.prompt < surelyPrompt):
			err = r.await(write)
			waits = false
			// The room of what a snapshot holds never comes, and it can hold the next
			// segments too. So twice as much goes for packets before the next wait. An
			// index is not worth that many segments.
			if keep == 0 {
				need[inBytes] = 2 * max(need[inBytes], step.made[inBytes])
			}
		}
		if !step.gone || tries <= 1 {
			break
		}
		tries--
	}
	if opens := keep == 0 && size[inFiles] > 0; err == nil && !opens { // a new segment can get no packets all the same
		r.yields[keep].times = 0
	}
	return err
}

// await runs write again until the volume shows the room of what was deleted.
// To delete more in the meantime would cost the ring all that it has.
func (r *segmentRing) await(write func() error) error {
	var before int64 // some can have come since write failed, so it runs at the first look
	for end := time.Now().Add(r.patience); time.Now().Before(end); {
		r.room.Unlock() // packets need not wait for the room of the index
		time.Sleep(r.patience / 100)
		r.room.Lock()
		free, _, _ := volumeRoom(r.cfg.Dir)
		if free > before {
			if err := write(); !isDiskFull(err) {
				r.prompt = 0
				return err
			}
		}
		before = free
	}
	return write()
}

// wholeBlocks returns what a file of size bytes takes on most file systems.
func wholeBlocks(size int64) int64 {
	return (size + blockSize - 1) / blockSize * blockSize
}

// roomStep is how the ring makes room for one write on a full volume.
type roomStep struct {
	keep  int        // how many of the newest segments with packets stay: one for the index
	unit  int        // what the volume lacks: bytes or files
	stuck []*segment // those that cannot be deleted
	left  share      // the room that was there before, as far as is known
	made  share      // the room that it has made
	gone  bool       // some segments are gone
	owed  bool       // the volume does not show the room of any of them
	// taken is set when others have got more than three quarters of the room
	// since pins last gave up some. If they had before that too, pins are paused.
	taken, paused bool
	yielded       bool // pins have given up some for this write
}

// yield is when pins last gave up segments, what made and used were then, and what
// was left on the volume. taken is that of the step, and times how often in a row they
// have for writes that found no room.
type yield struct {
	at               time.Time
	taken            bool
	times            int
	made, used, left share
}

// nextStep begins to make room for a write that takes size and has found none.
func (r *segmentRing) nextStep(size share, keep int) *roomStep {
	_, left, known := volumeRoom(r.cfg.Dir)
	left[inBytes] = max(left[inBytes], 0)
	step := &roomStep{keep: keep, unit: inBytes, left: left}
	step.left[inBytes] = min(left[inBytes], size[inBytes])
	switch {
	case !known:
		left = size // all that is known is that the write did not fit
	case left[inBytes] >= size[inBytes] && left[inFiles] < size[inFiles]:
		step.unit = inFiles
	}
	last := r.yields[keep]
	step.taken = r.othersTook(last, left, step.unit)
	inVain := step.taken && last.taken
	// A volume that shows room for the write hides who takes it, as with a quota.
	if left[inBytes] >= size[inBytes] && left[inFiles] >= size[inFiles] {
		inVain = inVain || last.times >= maxYields
	}
	step.paused = inVain && r.now().Sub(last.at) < pinPause
	return step
}

// othersTook reports whether others have got more than three quarters of the room that
// has gone since a yield, in bytes or in files. left is how much there still is at most.
func (r *segmentRing) othersTook(since yield, left share, unit int) bool {
	r.mu.Lock()
	own := r.used[unit] - since.used[unit]
	r.mu.Unlock()
	made := r.made[unit] - since.made[unit]
	others := since.left[unit] + made - left[unit] - own
	// A little is always gone: the index grows, and the file system needs some.
	return !since.at.IsZero() && made > 0 && others > 3*own && others*4 >= made
}

// makeRoom deletes segments for a write that takes size and will find no room.
func (r *segmentRing) makeRoom(size share) {
	r.room.Lock()
	defer r.room.Unlock()
	r.freeRoom(size, size, 0)
}

// freeRoom deletes closed segments until the volume has the room that a write needs,
// after one that takes size has found none. The newest ones with packets stay, as many
// as keep says.
func (r *segmentRing) freeRoom(size, need share, keep int) *roomStep {
	if !r.short.Swap(true) {
		iqlog.Warnf("Packet capture: %s has no room for the %d MB that the ring may take, so older segments go sooner", r.cfg.Dir, r.cfg.BudgetBytes>>20)
	}
	step := r.nextStep(size, keep)
	shown := false
	unit := step.unit
	for step.made[unit] < need[unit] {
		s, last := r.nextToGo(step)
		if s == nil {
			break
		}
		room := s.takes()              // no bytes if a crash left it empty
		linked := hasOtherName(s.path) // somebody keeps it
		remove := os.Remove
		if r.late && (last || step.made[unit]+room[unit] >= need[unit]) {
			remove = removeAndEmpty // which brings out the room of all
		}
		before, _, known := volumeRoom(r.cfg.Dir)
		err := remove(s.path)
		after, _, _ := volumeRoom(r.cfg.Dir)
		logRemoval(s, err)
		if err != nil && !os.IsNotExist(err) {
			step.stuck = append(step.stuck, s)
			continue
		}
		step.gone = true
		shown = shown || !known || after > before
		if err == nil && (!linked || after > before) { // otherwise another run was faster, and has the room
			step.made.add(room, 1)
			r.made.add(room, 1)
		}
		r.mu.Lock()
		r.forgetLocked([]*segment{s})
		r.mu.Unlock()
	}
	if step.gone {
		r.signal() // the index lists them still
	}
	if shown {
		r.prompt++
	}
	step.owed = step.made[inBytes] > 0 && !shown
	return step
}

// nextToGo returns the closed segment to delete next on a full volume, or nil: the
// oldest that is neither stuck nor pinned. Before a newer one goes in place of one
// with a pin, pins give up what they have too much of. last says that no other one
// can go after it.
func (r *segmentRing) nextToGo(step *roomStep) (next *segment, last bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unpinLocked(share{r.cfg.PinnedBudgetBytes, maxSegments / 2}, nil) // pins can have come since the maintenance
	kept := slices.Clone(step.stuck)
	for _, s := range slices.Backward(r.segs) {
		// The newest can have no packets where others keep the volume full.
		if len(kept) < len(step.stuck)+step.keep && s.bytes > pcapFileHeaderSize {
			kept = append(kept, s)
		}
	}
	closed := slices.DeleteFunc(slices.Clone(r.segs), func(s *segment) bool {
		return s.open || slices.Contains(kept, s)
	})
	if len(closed) > 0 && closed[0].pin() != PinNone {
		next = r.yieldPinLocked(step, kept)
	}
	last = true
	for _, s := range closed {
		switch {
		case s == next || s.pin() != PinNone:
		case next == nil:
			next = s
		default:
			last = false
		}
	}
	return next, last && (len(closed) == 1 || !r.pinsYieldLocked(step, next))
}

// pinsYieldLocked reports whether pins have more than half of what the ring has once
// a segment is gone, and are not paused.
func (r *segmentRing) pinsYieldLocked(step *roomStep, gone *segment) bool {
	var all, pinned share
	for _, s := range r.segs {
		if s == gone {
			continue
		}
		all.add(s.takes(), 1)
		if s.pin() != PinNone {
			pinned.add(s.takes(), 1)
		}
	}
	return !step.paused && pinned[step.unit] > all[step.unit]/2
}

// yieldPinLocked unpins a segment on a full volume and returns it, or nil: pins
// keep half of what the ring has there. When others get more than three quarters
// of the room that the ring makes, twice in a row, they would soon have that of
// every pin. So pins pause then. Packets and the index are judged apart: a little
// room for packets would hide what becomes of the much that the index needs. Where
// the volume does not tell what others take, pins pause after maxYields. Those in
// kept stay, so they keep their pins too.
func (r *segmentRing) yieldPinLocked(step *roomStep, kept []*segment) *segment {
	if !r.pinsYieldLocked(step, nil) {
		return nil
	}
	var held share
	for _, s := range r.segs {
		if s.pin() != PinNone {
			held.add(s.holds(), 1)
		}
	}
	held[step.unit]-- // one has to go
	s := r.unpinLocked(held, kept)
	if s != nil && !step.yielded {
		step.yielded = true
		last := &r.yields[step.keep]
		made := r.made
		made.add(step.made, -1)
		*last = yield{at: r.now(), taken: step.taken, times: last.times + 1, made: made, used: r.used, left: step.left}
	}
	return s
}

// evict deletes the oldest closed segments without a pin until the closed ones
// fit into room.
func (r *segmentRing) evict(room int64) {
	// A segment that cannot be deleted still takes its room on disk. It stays in
	// the budget and in its index, the next oldest goes in its place, and it is
	// tried again next time.
	var stuck []*segment
	for {
		r.mu.Lock()
		evict := r.overBudgetLocked(room, stuck)
		r.mu.Unlock()
		if len(evict) == 0 {
			return
		}
		var gone []*segment
		for _, s := range evict {
			err := os.Remove(s.path)
			logRemoval(s, err)
			if err != nil && !os.IsNotExist(err) {
				stuck = append(stuck, s)
				continue
			}
			gone = append(gone, s)
		}
		r.mu.Lock()
		r.forgetLocked(gone)
		r.mu.Unlock()
	}
}

// logRemoval notes that the file of a closed segment was deleted, or why not.
// Windows refuses while another program reads it.
func logRemoval(s *segment, err error) {
	if err != nil {
		iqlog.Debugf("capture ring: could not remove %s: %v", s.path, err)
		return
	}
	iqlog.Debugf("capture ring: removed %s", s.path)
}

// writeIndexes rewrites the indexes that need it and removes those of sets that
// have no segments left. It returns the size of this capture's own, and why it
// could not be written.
func (r *segmentRing) writeIndexes(final bool) (size int64, failed error) {
	r.mu.Lock()
	ops := r.planIndexesLocked(final)
	r.mu.Unlock()
	for _, w := range ops.writes {
		if w.set != nil {
			// Another run can have adopted the set too, and deleted some.
			w.index.Segments = slices.DeleteFunc(w.index.Segments, func(s IndexSegment) bool {
				_, err := os.Lstat(filepath.Join(r.cfg.Dir, s.File))
				return os.IsNotExist(err)
			})
		}
		written, err := writeIndexFile(w.path, w.index, r.remote)
		if err != nil {
			iqlog.Debugf("capture ring: could not write index %s: %v", w.path, err)
			r.mu.Lock()
			r.markUnwritten(w.set)
			r.mu.Unlock()
		}
		switch {
		case w.set == nil:
			size, failed = written, err
			if !final {
				r.showAlive(err == nil)
			}
		case err == nil:
			removeLock(w.path) // the index says now that the capture has ended
		}
	}
	for _, path := range ops.drop {
		err := os.Remove(path)
		switch {
		case err == nil || os.IsNotExist(err):
			removeLock(path)
		case path == r.indexPath:
			failed = err
		}
	}
	return size, failed
}

// unpinLocked unpins what is over limit, in bytes or in segments: the oldest closed
// ones, and those with loss before those of an investigation. Any client can call its
// connection one, so past half of the room they come first. It can also have loss for
// hours, so the source with the most pinned segments loses its oldest. One that others
// share with it stays pinned for them, and those in kept stay pinned too. It returns
// the last segment that has no pin any more, nil when there is none.
func (r *segmentRing) unpinLocked(limit share, kept []*segment) (last *segment) {
	var all, trials share
	for _, s := range r.segs {
		if s.pin() != PinNone {
			all.add(s.holds(), 1)
		}
		if len(s.pins[PinInvestigation]) > 0 {
			trials.add(s.holds(), 1)
		}
	}
	for unit, most := range limit {
		if all[unit] <= most {
			continue
		}
		loss, trial := r.claimsLocked(PinLoss, unit, kept), r.claimsLocked(PinInvestigation, unit, kept)
		for all[unit] > most && len(loss)+len(trial) > 0 {
			var c claim
			if len(trial) > 0 && (len(loss) == 0 || trials[unit] > most/2) {
				c, trial = trial[0], trial[1:]
			} else {
				c, loss = loss[0], loss[1:]
			}
			iqlog.Debugf("capture ring: pinned budget exceeded, %s is no longer pinned for %s: %s", c.seg.path, c.class, c.pin.reason)
			c.seg.pins[c.class] = slices.DeleteFunc(c.seg.pins[c.class], func(p pinned) bool { return p == c.pin })
			if c.class == PinInvestigation && len(c.seg.pins[c.class]) == 0 {
				trials.add(c.seg.holds(), -1)
			}
			if c.seg.pin() == PinNone {
				all.add(c.seg.holds(), -1)
				last = c.seg
			}
			r.markChanged(c.seg)
		}
	}
	return last
}

// share is an amount in bytes and in files.
type share [2]int64

const (
	inBytes = iota
	inFiles
)

// anyFiles is how many files fit where the system names no limit.
const anyFiles int64 = 1 << 40

func (h *share) add(more share, times int64) {
	for unit := range h {
		h[unit] += times * more[unit]
	}
}

// claim is the pin that one source has on a segment.
type claim struct {
	seg   *segment
	class PinClass
	pin   pinned
	// has is what the source has pinned from this segment on. It loses its
	// oldest first, so that is what it has left when the turn comes to this one.
	has share
}

// claimsLocked returns the pins of a class on closed segments other than those in
// kept, in the order in which they go when there are too many in a unit of share.
func (r *segmentRing) claimsLocked(class PinClass, unit int, kept []*segment) []claim {
	var claims []claim
	sources := map[string]share{}
	for _, s := range slices.Backward(r.segs) {
		for _, p := range slices.Backward(s.pins[class]) {
			has := sources[p.source]
			if p.source == "" {
				has = share{} // one that is not known stands for itself
			}
			has.add(s.holds(), 1)
			sources[p.source] = has
			if !s.open && !slices.Contains(kept, s) {
				claims = append(claims, claim{s, class, p, has})
			}
		}
	}
	slices.Reverse(claims)
	if len(claims) == 0 {
		return nil
	}
	// Full segments differ by less than a packet, so sizes are compared in average
	// segments. Of sources with as much as each other, the oldest pin goes first.
	var sum share
	for _, c := range claims {
		sum.add(c.seg.holds(), 1)
	}
	size := max(sum[unit]/int64(len(claims)), 1)
	slices.SortStableFunc(claims, func(a, b claim) int {
		return cmp.Compare((b.has[unit]+size/2)/size, (a.has[unit]+size/2)/size)
	})
	return claims
}

// overBudgetLocked returns the segments to delete for the closed ones to fit
// into room: the oldest that are neither pinned nor stuck.
func (r *segmentRing) overBudgetLocked(room int64, stuck []*segment) []*segment {
	var closed int64
	for _, s := range r.segs {
		if !s.open {
			closed += s.bytes
		}
	}
	left := len(r.segs)
	var evict []*segment
	for _, s := range r.segs {
		if closed <= room && left <= maxSegments {
			break
		}
		if s.pin() == PinNone && !s.open && !slices.Contains(stuck, s) {
			left--
			closed -= s.bytes
			evict = append(evict, s)
		}
	}
	return evict
}

// forgetGone forgets the pinned segments of earlier runs that another run has
// deleted. They would count against this run's own pins. It comes across those
// without a pin when it wants to delete them.
func (r *segmentRing) forgetGone() {
	var pinned []*segment
	r.mu.Lock()
	for _, s := range r.segs {
		if s.set != nil && s.pin() != PinNone {
			pinned = append(pinned, s)
		}
	}
	r.mu.Unlock()
	gone := slices.DeleteFunc(pinned, func(s *segment) bool {
		_, err := os.Lstat(s.path)
		return !os.IsNotExist(err)
	})
	r.mu.Lock()
	r.forgetLocked(gone)
	r.mu.Unlock()
}

// forgetLocked takes segments whose files are gone out of the ring. The capture
// and its maintenance can both have come to delete one.
func (r *segmentRing) forgetLocked(gone []*segment) {
	for _, s := range gone {
		if s.gone {
			continue
		}
		s.gone = true
		r.evicted++
		r.evBytes += s.bytes
		r.markChanged(s)
	}
	r.segs = slices.DeleteFunc(r.segs, func(s *segment) bool { return s.gone })
}

// planIndexesLocked returns the indexes that need rewriting, and those of
// sets that have no segments left.
func (r *segmentRing) planIndexesLocked(final bool) indexOps {
	var ops indexOps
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
			ops.writes = append(ops.writes, indexWrite{fs.indexPath, fs.index, fs})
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

	case r.dirty || final || (r.grown && now.Sub(r.written) >= growthInterval) || now.Sub(r.written) >= heartbeatInterval:
		ops.writes = append(ops.writes, indexWrite{r.indexPath, r.ownIndexLocked(now), nil})
		r.dirty, r.grown = false, false
		r.written = now
	}
	return ops
}

// markChanged flags the index that lists s for rewriting (mu held).
func (r *segmentRing) markChanged(s *segment) {
	if !s.legacy {
		r.markUnwritten(s.set)
	}
}

// markUnwritten flags the index of set, or this capture's own for nil, to be
// written at the next maintenance (mu held).
func (r *segmentRing) markUnwritten(set *foreignSet) {
	if set == nil {
		r.dirty = true
		return
	}
	set.dirty = true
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
		class := s.pin()
		entry := IndexSegment{
			File:        filepath.Base(s.path),
			Seq:         s.seq,
			FirstPacket: s.first,
			LastPacket:  s.last,
			Bytes:       s.bytes,
			Packets:     s.packets,
			Open:        s.open,
			Pinned:      class.String(),
			PinReason:   s.reason(class),
		}
		if class > PinLoss {
			entry.LossReason = s.reason(PinLoss)
		}
		out = append(out, entry)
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
		if s.pin() != PinNone {
			sum.Pinned++
			sum.PinnedBytes += s.bytes
		}
	}
	return sum
}

// writeIndexFile replaces path with idx atomically: a crash leaves either
// the old index or the new one, never a torn file. The temp file is created
// O_EXCL with a random name, and rename replaces a planted symlink rather
// than writing through it. On a network drive it is flushed. It returns the size of
// the new index.
func writeIndexFile(path string, idx RingIndex, remote func(*os.File) bool) (int64, error) {
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return 0, err
	}
	data = append(data, '\n')
	size := int64(len(data))
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return size, err
	}
	_, err = tmp.Write(data)
	if err == nil && remote(tmp) {
		err = flush(tmp)
	}
	if err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return size, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return size, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return size, err
	}
	return size, nil
}

// ReadRingIndex reads a capture index written by a rotating capture.
func ReadRingIndex(path string) (*RingIndex, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// One byte over the limit tells an index that is too large from one
	// that is cut off.
	data, err := io.ReadAll(io.LimitReader(f, maxIndexBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxIndexBytes {
		return nil, fmt.Errorf("the capture index is larger than %d MB", maxIndexBytes>>20)
	}
	var idx RingIndex
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&idx); err != nil {
		return nil, err
	}
	return &idx, nil
}

// diskFile is a capture file found in the ring's directory.
type diskFile struct {
	path string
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

// ownFile describes a regular file of this process's user. Others can create
// files in a shared directory too.
func ownFile(path string) (diskFile, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !ownedByCurrentUser(info) {
		return diskFile{}, false
	}
	return diskFile{path: path, size: info.Size(), mod: info.ModTime()}, true
}

// setOf returns the set that a segment, an index or a lock file belongs to.
func setOf(name, prefix string) (set string, ok bool) {
	if set, _, ok := parseSegmentName(name, prefix); ok {
		return set, true
	}
	for _, suffix := range []string{indexSuffix, lockSuffix} {
		if set, ok := strings.CutSuffix(name, suffix); ok && strings.HasPrefix(set, prefix) {
			return set, true
		}
	}
	return "", false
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
	sets := map[string][]string{}
	var legacy []diskFile
	for _, e := range entries {
		name := e.Name()
		if set, ok := setOf(name, r.cfg.Prefix); ok {
			sets[set] = append(sets[set], name)
			continue
		}
		temp := strings.HasPrefix(name, r.cfg.Prefix) && strings.HasSuffix(name, ".tmp") && strings.Contains(name, indexSuffix+".")
		if !temp && !isLegacyCaptureName(name, r.cfg.Prefix) {
			continue
		}
		f, ok := ownFile(filepath.Join(r.cfg.Dir, name))
		switch {
		case !ok:
		case !temp:
			legacy = append(legacy, f)
		case now.Sub(f.mod) > staleSetAge:
			_ = os.Remove(f.path)
		}
	}

	sort.Slice(legacy, func(i, j int) bool { return legacy[i].mod.After(legacy[j].mod) })
	for i, f := range legacy {
		if i >= legacyCaptureKeep && os.Remove(f.path) == nil {
			iqlog.Debugf("Removed old automatic capture %s", f.path)
			continue
		}
		r.segs = append(r.segs, &segment{path: f.path, first: f.mod, last: f.mod, bytes: f.size, legacy: true})
	}

	for set, names := range sets {
		r.adoptSet(set, names, now)
	}
	sort.SliceStable(r.segs, func(i, j int) bool {
		if !r.segs[i].first.Equal(r.segs[j].first) {
			return r.segs[i].first.Before(r.segs[j].first)
		}
		return r.segs[i].seq < r.segs[j].seq
	})
}

// adoptSet takes in the segments of an earlier run, unless it is still running.
// names are the set's files in a listing of the directory. One that has stopped
// since then can have more, so those in its index are looked for by name.
func (r *segmentRing) adoptSet(set string, names []string, now time.Time) {
	indexPath := filepath.Join(r.cfg.Dir, set+indexSuffix)
	// The order matters: a capture holds its lock from before it has an index
	// until it has written the last one.
	file, indexed := ownFile(indexPath)
	held, known := fileIsHeld(lockPath(indexPath))
	if held {
		return
	}
	var fs *foreignSet
	listed := map[string]IndexSegment{}
	if indexed {
		idx, err := ReadRingIndex(indexPath)
		switch {
		case os.IsNotExist(err):
			// Its capture has ended since, and kept nothing.

		case err != nil && !known && now.Sub(file.mod) < staleSetAge:
			// It may be another process's and is left alone.
			iqlog.Warnf("Capture index %s cannot be read: %v", indexPath, err)
			return

		case err != nil:
			// The segments count as unpinned captures from here on.
			iqlog.Warnf("Removed the capture index %s, which cannot be read (%v); its segments are no longer pinned", indexPath, err)
			_ = os.Remove(indexPath)

		case !idx.Closed && !known && !isAbandoned(idx, file.mod, now):
			return

		default:
			fs = &foreignSet{indexPath: indexPath, index: *idx}
			for _, s := range idx.Segments {
				name := filepath.Base(s.File)
				listed[name] = s
				names = append(names, name)
			}
		}
	}

	found, inIndex := 0, 0
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		of, seq, ok := parseSegmentName(name, r.cfg.Prefix)
		if !ok || of != set {
			continue
		}
		f, ok := ownFile(filepath.Join(r.cfg.Dir, name))
		if !ok {
			continue
		}
		found++
		seg := &segment{path: f.path, seq: seq, first: f.mod, last: f.mod, bytes: f.size, set: fs, legacy: fs == nil}
		if s, ok := listed[name]; ok {
			inIndex++
			if !s.FirstPacket.IsZero() {
				seg.first, seg.last = s.FirstPacket, s.LastPacket
			}
			if s.Open && f.mod.After(seg.last) {
				seg.last = f.mod // it grew after the index was written
			}
			seg.packets = s.Packets
			if s.LossReason != "" {
				seg.pins[PinLoss] = []pinned{{reason: s.LossReason}}
			}
			if class := parsePinClass(s.Pinned); class != PinNone {
				seg.pins[class] = []pinned{{reason: cmp.Or(s.PinReason, s.Pinned)}}
			}
		}
		r.segs = append(r.segs, seg)
	}

	switch {
	case fs != nil:
		if !fs.index.Closed || inIndex != found || inIndex != len(listed) {
			fs.index.Closed = true
			fs.dirty = true
		}
		r.foreign = append(r.foreign, fs)

	case found > 0:
		removeLock(indexPath)

	default:
		// A capture that is starting has a lock file and nothing else yet.
		if lock, ok := ownFile(lockPath(indexPath)); ok && now.Sub(lock.mod) > staleSetAge {
			_ = os.Remove(lock.path)
		}
	}
}

// lockPath returns the file that the capture with this index holds.
func lockPath(indexPath string) string {
	return strings.TrimSuffix(indexPath, indexSuffix) + lockSuffix
}

// releaseLock ends what hold began. The file goes unless the index could not be
// marked closed: then it says that nobody runs the capture any more. Windows
// does not remove an open file.
func (r *segmentRing) releaseLock(remove bool) {
	if r.lock == nil {
		return
	}
	_ = r.lock.Close()
	if remove {
		_ = os.Remove(lockPath(r.indexPath))
	}
	r.lock = nil
}

// showAlive tells other runs that this capture goes on: by its lock, and where
// files cannot be locked by the age of its index. That one is new if it was
// written, and otherwise only gets the time.
func (r *segmentRing) showAlive(written bool) {
	if index, ok := ownFile(r.indexPath); ok && !written {
		now := time.Now()
		_ = os.Chtimes(index.path, now, now)
	}
	r.renewLock()
}

// renewLock makes the lock file again when it is gone, as after a clean-up of
// old files or with a directory that was deleted and made again. The file gets
// its name once it is held. Before that, others would take this capture for one
// that has ended.
func (r *segmentRing) renewLock() {
	if r.lock == nil {
		return
	}
	path := lockPath(r.indexPath)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return
	}
	f, err := os.CreateTemp(r.cfg.Dir, filepath.Base(r.indexPath)+".*.tmp")
	if err != nil {
		return
	}
	if !hold(f) || os.Rename(f.Name(), path) != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return
	}
	r.releaseLock(false)
	r.lock = f
}

// removeLock removes the lock file of a set whose capture has ended.
func removeLock(indexPath string) {
	if lock, ok := ownFile(lockPath(indexPath)); ok {
		_ = os.Remove(lock.path)
	}
}

// isAbandoned reports whether a capture that has not closed its index has
// ended, when no lock says so: those of earlier versions have none, nor have
// those on file systems without locks. The number of its process says little,
// in a container it is the same at every start.
func isAbandoned(idx *RingIndex, modified, now time.Time) bool {
	if alive, known := processAlive(idx.PID); known && !alive {
		return true
	}
	return now.Sub(modified) >= staleSetAge
}
