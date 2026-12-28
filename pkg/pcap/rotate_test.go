package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"
	"github.com/iqhive/iqlog"
)

// testEpoch is the synthetic packet clock's origin: the wall clock at
// start, so files aged by hours are older than every synthetic packet.
var testEpoch = time.Now().Truncate(time.Second)

// startRing starts a rotating capture in a fresh directory, with the
// ring's clock frozen at testEpoch so the periodic sync never rolls a
// segment by age behind the test's back.
func startRing(t *testing.T, dir string, rot RotationConfig) *PacketCapture {
	t.Helper()
	saved := ringClock
	ringClock = func() time.Time { return testEpoch }
	t.Cleanup(func() { ringClock = saved })
	rot.Dir = dir
	if rot.Prefix == "" {
		rot.Prefix = "netsplain_test_"
	}
	pc, err := NewPacketCapture(CaptureConfig{RingBufferSize: 16, Rotation: &rot})
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.Start(); err != nil {
		t.Fatal(err)
	}
	return pc
}

// logTo sends everything that is logged during the test to w.
func logTo(t *testing.T, w io.Writer) {
	t.Helper()
	before := iqlog.GetWriter()
	if err := iqlog.SetWriter(w); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := iqlog.SetWriter(before); err != nil {
			t.Error(err)
		}
	})
}

// logged returns where everything goes that is logged during the test. It is
// for a test that logs from one goroutine.
func logged(t *testing.T) *bytes.Buffer {
	t.Helper()
	var log bytes.Buffer
	logTo(t, &log)
	return &log
}

// onLog is a writer for logTo that acts on each line.
type onLog func(line string)

func (act onLog) Write(line []byte) (int, error) {
	act(string(line))
	return len(line), nil
}

// maintain does what the ring's maintenance does, at a time of the test's
// choosing.
func maintain(t *testing.T, pc *PacketCapture) {
	t.Helper()
	if err := pc.ring.maintain(false); err != nil {
		t.Fatal(err)
	}
}

// packet is a synthetic packet of size bytes carrying id.
func packet(id uint32, size int) []byte {
	b := make([]byte, size)
	binary.BigEndian.PutUint32(b, id)
	return b
}

// readPcap reads every record of a pcap file. It fails on a torn record,
// which is what a crash-safe writer must never leave.
func readPcap(t *testing.T, path string) (ids []uint32, times []time.Time) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	for {
		data, ci, err := r.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return ids, times
		}
		if err != nil {
			t.Fatalf("%s: record %d: %v", path, len(ids), err)
		}
		ids = append(ids, binary.BigEndian.Uint32(data))
		times = append(times, ci.Timestamp)
	}
}

// segmentFiles lists the directory's segment files in name order.
func segmentFiles(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "*_[0-9][0-9][0-9][0-9][0-9][0-9].pcap"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(matches)
	return matches
}

func mustIndex(t *testing.T, pc *PacketCapture) *RingIndex {
	t.Helper()
	sum := pc.RingSummary()
	if sum == nil {
		t.Fatal("no ring summary")
	}
	idx, err := ReadRingIndex(sum.IndexPath)
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func capture(t *testing.T, pc *PacketCapture, id uint32, size int, ts time.Time) {
	t.Helper()
	if err := pc.CapturePacket(packet(id, size), ts); err != nil {
		t.Fatal(err)
	}
}

// Segments close at SegmentBytes: every file is a complete pcap no larger
// than the segment size, sequence-named, and together they hold every
// packet in order. The index lists the same files with the same counts.
func TestRingRollsOverBySize(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 4096, BudgetBytes: 1 << 20})
	const n = 200
	for i := 0; i < n; i++ {
		capture(t, pc, uint32(i), 200, testEpoch.Add(time.Duration(i)*time.Millisecond))
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}

	files := segmentFiles(t, dir)
	if len(files) < 10 {
		t.Fatalf("got %d segments, want about 11", len(files))
	}
	var next uint32
	for i, f := range files {
		if !strings.HasSuffix(f, fmt.Sprintf("_%06d.pcap", i+1)) {
			t.Errorf("segment %d is named %s", i+1, f)
		}
		info, _ := os.Stat(f)
		if info.Size() > 4096 {
			t.Errorf("%s is %d bytes, above the 4096-byte segment size", f, info.Size())
		}
		ids, _ := readPcap(t, f)
		for _, id := range ids {
			if id != next {
				t.Fatalf("%s: packet %d where %d was expected", f, id, next)
			}
			next++
		}
	}
	if next != n {
		t.Fatalf("segments hold %d packets, want %d", next, n)
	}

	idx := mustIndex(t, pc)
	if !idx.Closed || idx.Version != ringIndexVersion || len(idx.Segments) != len(files) {
		t.Fatalf("index: closed=%v version=%d segments=%d (files %d)", idx.Closed, idx.Version, len(idx.Segments), len(files))
	}
	var packets int64
	for i, s := range idx.Segments {
		info, _ := os.Stat(filepath.Join(dir, s.File))
		if info == nil || info.Size() != s.Bytes || s.Seq != i+1 || s.Open {
			t.Errorf("index segment %+v does not match its file", s)
		}
		if s.LastPacket.Before(s.FirstPacket) || s.FirstPacket.Before(testEpoch) {
			t.Errorf("index segment %d time range %v..%v", s.Seq, s.FirstPacket, s.LastPacket)
		}
		packets += s.Packets
	}
	if packets != n {
		t.Errorf("index counts %d packets, want %d", packets, n)
	}
	if sum := pc.RingSummary(); sum.Segments != len(files) || sum.Packets != n || filepath.Dir(sum.IndexPath) != dir {
		t.Errorf("summary %+v", sum)
	}
}

// A segment is closed once its first packet is RotateInterval old, both
// when a later packet arrives and, on a quiet link, by the periodic sync.
func TestRingRollsOverByTime(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 1 << 30, RotateInterval: time.Minute})

	for i := 0; i < 6; i++ {
		capture(t, pc, uint32(i), 100, testEpoch.Add(time.Duration(i)*40*time.Second))
	}
	pc.syncRing(testEpoch.Add(5 * 40 * time.Second))
	if got := len(segmentFiles(t, dir)); got != 3 {
		t.Fatalf("after packet-driven roll-over: %d segments, want 3", got)
	}
	open := func() bool {
		pc.mutex.Lock()
		defer pc.mutex.Unlock()
		return pc.ring.cur.seg != nil
	}
	if !open() {
		t.Fatal("the newest segment is not old yet and must stay open")
	}

	pc.syncRing(testEpoch.Add(10 * time.Minute))
	if open() {
		t.Fatal("sync did not close a segment older than RotateInterval")
	}
	capture(t, pc, 6, 100, testEpoch.Add(11*time.Minute))
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	files := segmentFiles(t, dir)
	if len(files) != 4 {
		t.Fatalf("got %d segments, want 4", len(files))
	}
	for i, f := range files {
		ids, _ := readPcap(t, f)
		want := 2
		if i == 3 {
			want = 1
		}
		if len(ids) != want {
			t.Errorf("%s holds %d packets, want %d", f, len(ids), want)
		}
	}
}

// writeSegments writes count segments of one 1000-byte packet each (with a
// 1500-byte segment size every packet starts a new segment), ten seconds
// apart (beyond the pin margin), starting at start.
func writeSegments(t *testing.T, pc *PacketCapture, firstID, count int, start time.Time) {
	t.Helper()
	for i := 0; i < count; i++ {
		capture(t, pc, uint32(firstID+i), 1000, start.Add(time.Duration(i)*10*time.Second))
	}
	pc.syncRing(start)
}

const testSegBytes = 1040

// ringOf is a budget for n segments of writeSegments. The one being written
// takes a whole segment's 1500 bytes of it.
func ringOf(n int64) int64 { return (n-1)*testSegBytes + 1500 }

// Over budget, the oldest segments go first and the newest stay.
func TestRingEvictsOldestFirst(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(4), PinnedBudgetBytes: 1})
	writeSegments(t, pc, 0, 10, testEpoch)
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	files := segmentFiles(t, dir)
	var names []string
	for _, f := range files {
		names = append(names, f[len(f)-11:])
	}
	if got := strings.Join(names, ","); got != "000007.pcap,000008.pcap,000009.pcap,000010.pcap" {
		t.Fatalf("kept %s, want the newest four", got)
	}
	idx := mustIndex(t, pc)
	if idx.EvictedSegments != 6 || idx.EvictedBytes != 6*testSegBytes || len(idx.Segments) != 4 {
		t.Fatalf("index: evicted %d (%d bytes), %d segments", idx.EvictedSegments, idx.EvictedBytes, len(idx.Segments))
	}
}

// The capture and its maintenance can both come to delete the same segment.
func TestRingCountsWhatItDeletesOnce(t *testing.T) {
	const segments = 200
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(segments)})
	writeSegments(t, pc, 0, segments, testEpoch)
	pc.ring.stopMaintenance(true)
	var deleting sync.WaitGroup
	for range 4 { // the capture on a full volume, and its maintenance
		deleting.Go(func() { pc.ring.evict(0) })
	}
	deleting.Wait()
	left := len(segmentFiles(t, dir))
	if got := pc.RingSummary(); left != 1 || got.Segments != 1 || got.Evicted != segments-1 || got.EvictedBytes != (segments-1)*testSegBytes {
		t.Errorf("%d segments, %d evicted (%d bytes), %d on disk; want the open one, and each of the others once", got.Segments, got.Evicted, got.EvictedBytes, left)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Another run can have deleted what this one has taken in as well. There is room
// then, and the ring forgets those segments. The index follows at once, while the
// volume still has room for it.
func TestRingMakesRoomWhereAnotherRunHasDeleted(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(10)}
	earlier := startRing(t, dir, rot)
	writeSegments(t, earlier, 0, 3, testEpoch)
	if err := earlier.Stop(); err != nil {
		t.Fatal(err)
	}
	pc := startRing(t, dir, rot)
	pc.ring.stopMaintenance(true)
	pc.ring.kick = make(chan struct{}, 1) // nothing is left to do from the start
	for _, path := range segmentFiles(t, dir) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	step := pc.ring.freeRoom(share{1, 0}, share{1, 0}, 0)
	if left, asked := pc.RingSummary().Earlier, len(pc.ring.kick); !step.gone || step.owed || left != 0 || asked != 1 {
		t.Errorf("some are gone: %v, the volume owes their room: %v, it counts %d deleted segments, and the maintenance has %d things to do; want true, false, 0 and 1", step.gone, step.owed, left, asked)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Some systems do not say how much room there is. Whether it comes late cannot be told
// there, so the ring does not wait for any.
func TestRingWhereNobodyKnowsTheRoom(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(10)})
	pc.ring.stopMaintenance(true)
	writeSegments(t, pc, 0, 3, testEpoch)
	pc.ring.cfg.Dir = filepath.Join(dir, "none") // nobody knows how much there is where nothing is
	step := pc.ring.freeRoom(share{1, 0}, share{1, 0}, 0)
	pc.ring.cfg.Dir = dir
	if left := len(segmentFiles(t, dir)); left != 2 || step.made[inBytes] == 0 || step.owed {
		t.Errorf("%d of 3 segments are left, and the volume owes the room of the others: %v; want one gone, and false", left, step.owed)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Somebody can keep a segment under a second name. Its room does not come back when
// the ring deletes it.
func TestHasOtherName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "segment")
	check := func(when string, want bool) {
		t.Helper()
		if got := hasOtherName(path); got != want {
			t.Errorf("%s: it has a second name: %v, want %v", when, got, want)
		}
	}
	check("before there is a file", false)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("a new file", false)
	if err := os.Link(path, path+".kept"); err != nil {
		t.Fatal(err)
	}
	check("after it was linked", true)
	if err := os.Remove(path + ".kept"); err != nil {
		t.Fatal(err)
	}
	check("after the link has gone", false)
}

// Two runs can have taken in the same earlier one. The pinned segments of it that
// the other run deletes do not count against this run's own pins.
func TestRingForgetsPinsThatAnotherRunHasDeleted(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(12), PinnedBudgetBytes: 5 * testSegBytes}
	earlier := startRing(t, dir, rot)
	writeSegments(t, earlier, 0, 5, testEpoch)
	earlier.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", "a client")
	if err := earlier.Stop(); err != nil {
		t.Fatal(err)
	}
	pc := startRing(t, dir, rot)
	for _, path := range segmentFiles(t, dir) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for end := time.Now().Add(time.Minute); pc.RingSummary().Earlier > 0; time.Sleep(syncInterval / 20) {
		if time.Now().After(end) {
			t.Fatalf("the ring still counts %d segments that another run has deleted", pc.RingSummary().Earlier)
		}
	}
	now := testEpoch.Add(time.Hour)
	writeSegments(t, pc, 100, 5, now)
	pc.Pin(now, now.Add(time.Hour), PinLoss, "", "another client")
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := pc.RingSummary(); got.Pinned != 5 || got.Segments != 5 {
		t.Errorf("%d of %d segments are pinned, want all 5", got.Pinned, got.Segments)
	}
}

// What earlier runs left beyond the budget of a new one goes at its start. The
// maintenance does it, so the start does not wait for that.
func TestRingStartsWithinItsBudget(t *testing.T) {
	dir := t.TempDir()
	earlier := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(10)})
	writeSegments(t, earlier, 0, 10, testEpoch)
	earlier.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", "")
	if err := earlier.Stop(); err != nil {
		t.Fatal(err)
	}
	ring, err := openSegmentRing(RotationConfig{Dir: dir, Prefix: "netsplain_test_", SegmentBytes: 1500, BudgetBytes: ringOf(5), PinnedBudgetBytes: 2 * testSegBytes})
	if err != nil {
		t.Fatal(err)
	}
	if asked, left := len(ring.kick), len(segmentFiles(t, dir)); asked != 1 || left != 10 {
		t.Errorf("the maintenance has %d things to do, with %d segments left, want 1 and all 10", asked, left)
	}
	if err := ring.maintain(false); err != nil {
		t.Fatal(err)
	}
	if got := len(segmentFiles(t, dir)); got != 4 {
		t.Errorf("%d segments are left at the start, want 4 and room for the next", got)
	}
	if err := ring.maintain(true); err != nil {
		t.Fatal(err)
	}
}

// While a segment fills up, all of them together stay within the budget. The
// ring looks at it when a segment ends, and then only every two seconds.
func TestRingKeepsRoomForTheOpenSegment(t *testing.T) {
	dir := t.TempDir()
	const budget = 4 * 1200
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1200, BudgetBytes: budget})
	pc.ring.stopMaintenance(true) // it is done here instead
	for i := range 20 {
		at := testEpoch.Add(time.Duration(i) * time.Second)
		for _, size := range []int{100, 1000} { // the first begins a segment, the second fills it
			capture(t, pc, uint32(i), size, at)
			if _, err := pc.Sync(); err != nil {
				t.Fatal(err)
			}
			if size == 100 {
				maintain(t, pc)
			}
		}
		var total int64
		files := segmentFiles(t, dir)
		for _, path := range files {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			total += info.Size()
		}
		if total > budget || len(files) != min(i+1, 4) {
			t.Errorf("%d bytes in %d segments after %d were written, want %d and at most %d bytes", total, len(files), i+1, min(i+1, 4), budget)
		}
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A server pins as a connection ends, before it closes it. That does not wait until
// a full or slow disk has taken the packets.
func TestRingPinDoesNotWaitForTheDisk(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{})
	capture(t, pc, 1, 1000, testEpoch)
	pc.mutex.Lock() // as the write does
	done := make(chan struct{})
	go func() {
		defer close(done)
		pc.Pin(testEpoch, testEpoch, PinLoss, "", "")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the pin waits for the write")
	}
	pc.mutex.Unlock()
	<-done
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := pc.RingSummary().Pinned; got != 1 {
		t.Errorf("%d segments are pinned, want 1", got)
	}
}

// A pinned segment survives eviction; the pin is in the index with its
// class and reason.
func TestRingPinSurvivesEviction(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(4), PinnedBudgetBytes: 2 * testSegBytes})
	writeSegments(t, pc, 0, 3, testEpoch)

	pc.Pin(testEpoch.Add(10*time.Second), testEpoch.Add(10*time.Second), PinInvestigation, "investigation trial from 192.0.2.1:40000", "")
	writeSegments(t, pc, 3, 10, testEpoch.Add(time.Hour))
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	idx := mustIndex(t, pc)
	var pinned []string
	for _, s := range idx.Segments {
		if s.Pinned != "" {
			pinned = append(pinned, fmt.Sprintf("%d:%s:%s", s.Seq, s.Pinned, s.PinReason))
		}
	}
	want := "2:investigation:investigation trial from 192.0.2.1:40000"
	if got := strings.Join(pinned, ","); got != want {
		t.Fatalf("pinned %s\nwant %s", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, idx.Segments[0].File)); err != nil || idx.Segments[0].Seq != 2 {
		t.Errorf("pinned segment %s was removed: %v", idx.Segments[0].File, err)
	}
	for _, seq := range []int{1, 3} {
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%s_%06d.pcap", idx.Set, seq))); !os.IsNotExist(err) {
			t.Errorf("unpinned segment %d, older than the newest, should have been evicted (%v)", seq, err)
		}
	}
	// The budget still holds: the pinned one plus the newest unpinned.
	var total int64
	for _, s := range idx.Segments {
		total += s.Bytes
	}
	if total > 4*testSegBytes {
		t.Errorf("ring holds %d bytes, budget %d", total, 4*testSegBytes)
	}
}

// When pinned bytes exceed their budget, the weakest class goes first and
// within a class the oldest: an investigation pin outlives newer loss pins.
func TestRingPinnedBudgetDropsWeakestOldest(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(10), PinnedBudgetBytes: 3 * testSegBytes})
	writeSegments(t, pc, 0, 1, testEpoch)
	pc.Pin(testEpoch, testEpoch, PinInvestigation, "trial", "")
	for i := 1; i <= 4; i++ {
		ts := testEpoch.Add(time.Duration(i) * time.Minute)
		writeSegments(t, pc, i, 1, ts)
		pc.Pin(ts, ts, PinLoss, fmt.Sprintf("loss %d", i), "")
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range mustIndex(t, pc).Segments {
		got = append(got, fmt.Sprintf("%d=%s", s.Seq, s.Pinned))
	}
	want := "1=investigation,2=,3=,4=loss,5=loss"
	if strings.Join(got, ",") != want {
		t.Fatalf("pins %s, want %s", strings.Join(got, ","), want)
	}
}

// The pin of the open segment waits until that is finished. It takes part in what
// there is room for, so an older one goes.
func TestRingKeepsThePinOfTheOpenSegment(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(10), PinnedBudgetBytes: testSegBytes - 1})
	pc.ring.stopMaintenance(true) // it is done here instead
	writeSegments(t, pc, 0, 2, testEpoch)
	pc.Pin(testEpoch, testEpoch.Add(time.Minute), PinLoss, "", "")
	maintain(t, pc)
	if segs := mustIndex(t, pc).Segments; len(segs) != 2 || segs[0].Pinned != "" || !segs[1].Open || segs[1].Pinned != "loss" {
		t.Errorf("with room for less than one pinned segment: %+v, want the open one pinned", segs)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if segs := mustIndex(t, pc).Segments; segs[1].Pinned != "" {
		t.Errorf("the last segment is pinned for %s after the stop, with no room for it", segs[1].Pinned)
	}
}

// Any client can say that its connection is a trial. However many of them do,
// the pins for the loss that others had keep half of the pinned budget.
func TestRingTrialsDoNotDisplaceLoss(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(20), PinnedBudgetBytes: 4 * testSegBytes})
	pc.ring.stopMaintenance(true) // it is done here instead
	seq := 0
	pinned := func(class PinClass, count int) string {
		for range count {
			at := testEpoch.Add(time.Duration(seq) * time.Minute)
			writeSegments(t, pc, seq, 1, at)
			pc.Pin(at, at, class, "", "")
			seq++
		}
		// The newest segment is open, and cannot be unpinned.
		capture(t, pc, 1000, 1000, testEpoch.Add(time.Duration(seq)*time.Hour))
		seq++
		if _, err := pc.Sync(); err != nil {
			t.Fatal(err)
		}
		maintain(t, pc)
		var got []string
		for _, s := range mustIndex(t, pc).Segments {
			if s.Pinned != "" {
				got = append(got, fmt.Sprintf("%d=%s", s.Seq, s.Pinned))
			}
		}
		return strings.Join(got, " ")
	}
	if got, want := pinned(PinLoss, 1), "1=loss"; got != want {
		t.Errorf("one connection with loss: pins %s, want %s", got, want)
	}
	pc.Pin(testEpoch, testEpoch, PinInvestigation, "", "") // also in that segment
	if got, want := pinned(PinInvestigation, 6), "1=loss 6=investigation 7=investigation 8=investigation"; got != want {
		t.Errorf("after six trials: pins %s, want %s", got, want)
	}
	if got, want := pinned(PinLoss, 2), "7=investigation 8=investigation 10=loss 11=loss"; got != want {
		t.Errorf("after more loss: pins %s, want %s", got, want)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A client can have loss for as long as it likes, also over IPv4 and IPv6 at
// once. It then loses its own oldest pins, and not those of others.
func TestRingSharesItsPinsAmongClients(t *testing.T) {
	for _, tt := range []struct {
		what    string
		clients []string // of a segment each
		want    []string
	}{
		// Once each has one, the oldest goes first.
		{"one client", []string{"a", "b", "c", "c", "c", "c,d", "c", "c"}, []string{"2 of b", "6 of d", "8 of c"}},
		{"two in the same segments", []string{"a", "b", "c,d", "c,d", "c,d", "c,d", "c,d"}, []string{"1 of a", "2 of b", "7 of c"}},
		{"two in turn", []string{"a", "c", "d", "c", "d", "c", "d"}, []string{"1 of a", "6 of c", "7 of d"}},
		{"some that are not known", []string{"", "", "", "a", "a"}, []string{"2 of ", "3 of ", "5 of a"}},
	} {
		for n := range 4 {
			class, atOnce := []PinClass{PinLoss, PinInvestigation}[n%2], n >= 2
			t.Run(fmt.Sprintf("%s %s, all at once %v", tt.what, class, atOnce), func(t *testing.T) {
				pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1100, BudgetBytes: 40 * testSegBytes, PinnedBudgetBytes: 3 * testSegBytes})
				pc.ring.stopMaintenance(true) // it is done here instead, or at the end
				for i, clients := range tt.clients {
					at := testEpoch.Add(time.Duration(i) * time.Minute)
					writeSegments(t, pc, i, 1, at)
					for client := range strings.SplitSeq(clients, ",") {
						pc.Pin(at, at, class, "of "+client, client)
						pc.Pin(at, at, class, "again of "+client, client)
					}
					if !atOnce {
						maintain(t, pc)
					}
				}
				if err := pc.Stop(); err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, s := range mustIndex(t, pc).Segments {
					if s.Pinned != "" {
						got = append(got, fmt.Sprintf("%d %s", s.Seq, s.PinReason))
					}
				}
				if !slices.Equal(got, tt.want) {
					t.Errorf("pinned %q, want %q", got, tt.want)
				}
			})
		}
	}
}

// Packets can claim any number of source addresses, and all of them are in one
// segment. The ring remembers a few, once each.
func TestRingBoundsTheSourcesOfAPin(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(10)})
	writeSegments(t, pc, 0, 1, testEpoch)
	pc.ring.stopMaintenance(true)
	var want []pinned
	for i := range 1000 {
		p := pinned{reason: fmt.Sprintf("the %dth", i), source: fmt.Sprint(i / 2)}
		pc.Pin(testEpoch, testEpoch, PinLoss, p.reason, p.source)
		if i%2 == 0 && len(want) < maxPinSources {
			want = append(want, p)
		}
	}
	if got := pc.ring.segs[0].pins[PinLoss]; !slices.Equal(got, want) {
		t.Errorf("pinned %q, want %q", got, want)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// On a full volume pins give up what they have beyond half of the room, as much
// as a write needs. When others get more than three quarters of the room that the
// ring makes, twice in a row, they wait before they give up more.
func TestRingPinsGiveUpRoomInSteps(t *testing.T) {
	const kb = 1 << 10
	now := testEpoch
	r := &segmentRing{
		// Nobody knows how much room there is where nothing is.
		cfg: RotationConfig{Dir: filepath.Join(t.TempDir(), "none"), SegmentBytes: 100 * kb, PinnedBudgetBytes: 1 << 30},
		now: func() time.Time { return now },
	}
	for i := range 52 {
		s := &segment{seq: i, bytes: 100 * kb}
		if i < 36 {
			s.pins[PinLoss] = []pinned{{reason: "loss"}}
		}
		r.segs = append(r.segs, s)
	}
	for i, tt := range []struct {
		uses   int64 // what the ring gets of the room before the volume is full again
		left   int64 // room that is still there, not enough for the write
		passed time.Duration
		index  int // 1 for the index
		goes   int // how many segments the write needs
		pinned int // how many of those left are
	}{
		{goes: 1, pinned: 35},
		{goes: 1, pinned: 34},                       // others have it all
		{goes: 1, pinned: 34},                       // and again
		{uses: 48 * kb, goes: 1, pinned: 34},        // a quarter of the last two is too little
		{uses: 28 * kb, goes: 1, pinned: 33},        // and 76 KB of the last three are enough
		{goes: 9, pinned: 24},                       // others have it all, whatever the write needs
		{goes: 9, pinned: 24},                       // and again
		{passed: pinPause - 1, goes: 1, pinned: 24}, // for so long
		{passed: 1, goes: 1, pinned: 23},            // and then for one write more
		{goes: 1, pinned: 23},
		{index: 1, goes: 1, pinned: 22},       // the index is judged by itself
		{index: 1, goes: 1, pinned: 21},       // others have it all
		{index: 1, goes: 1, pinned: 21},       // and again
		{left: 52 * kb, goes: 1, pinned: 21},  // what is left is not the ring's yet
		{left: 600 * kb, goes: 1, pinned: 20}, // but others have a seventh now, and no more
	} {
		now = now.Add(tt.passed)
		r.used[inBytes] += tt.uses
		step := r.nextStep(share{tt.left, 0}, tt.index)
		for range tt.goes {
			s, _ := r.nextToGo(step)
			if s == nil {
				t.Fatalf("write %d: there is nothing to delete", i+1)
			}
			step.made.add(s.holds(), 1)
			r.made.add(s.holds(), 1)
			r.forgetLocked([]*segment{s})
		}
		r.yields[tt.index].times = 0 // the write has found room now
		if got := len(r.claimsLocked(PinLoss, 0, nil)); got != tt.pinned {
			t.Errorf("write %d: %d segments are pinned, want %d", i+1, got, tt.pinned)
		}
	}
}

// A write can take segments without a pin first. They count as room that the ring has
// made too, so others are judged by all that went for the write.
func TestRingJudgesWholeWrites(t *testing.T) {
	const kb = 1 << 10
	r := &segmentRing{
		// Nobody knows how much room there is where nothing is.
		cfg: RotationConfig{Dir: filepath.Join(t.TempDir(), "none"), SegmentBytes: 100 * kb, PinnedBudgetBytes: 1 << 30},
		now: func() time.Time { return testEpoch },
	}
	for i := range 20 {
		s := &segment{seq: i, bytes: 100 * kb}
		if i%2 == 1 || i > 6 {
			s.pins[PinLoss] = []pinned{{reason: "loss"}}
		}
		r.segs = append(r.segs, s)
	}
	for i, paused := range []bool{false, false, true} {
		step := r.nextStep(share{}, 0)
		if step.paused != paused {
			t.Errorf("write %d: pins are paused: %v, want %v", i+1, step.paused, paused)
		}
		for range 2 {
			if s, _ := r.nextToGo(step); s != nil {
				step.made.add(s.holds(), 1)
				r.made.add(s.holds(), 1)
				r.forgetLocked([]*segment{s})
			}
		}
		r.used[inBytes] += 40 * kb // others have four fifths
	}
}

// The list of segments, and with it the index, shows what is on disk. So a segment
// is not pinned for packets that could not be written: it can be without any.
func TestRingPinsWhatIsOnDisk(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{})
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.Pin(testEpoch, testEpoch, PinLoss, "", "")
	want := func(packets int64, pinned int, when string) {
		t.Helper()
		if sum := pc.RingSummary(); sum.Packets != packets || sum.Pinned != pinned || sum.Segments != 1 {
			t.Errorf("%s the ring lists %d packets and %d of %d segments are pinned, want %d and %d of one", when, sum.Packets, sum.Pinned, sum.Segments, packets, pinned)
		}
	}
	batch := func() {
		t.Helper()
		capture(t, pc, 0, 100, testEpoch)
		if err := pc.flushRingBuffer(); err != nil {
			t.Fatal(err)
		}
	}
	batch()
	want(0, 0, "before the write")
	file := pc.file
	pc.file = nil // so that the write fails
	if _, err := pc.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := pc.commitBatch(); err == nil {
		t.Fatal("a packet can be written without a file")
	}
	want(0, 0, "after a failed write")
	pc.file = file
	batch()
	if _, err := pc.Sync(); err != nil {
		t.Fatal(err)
	}
	want(1, 1, "after the next write")
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Pins pause after some writes in a row that find no room all the same. One that
// finds it begins a new row, for packets and for the index by themselves. A new
// segment does not: there can be no room for its packets.
func TestRingYieldsInARow(t *testing.T) {
	r := &segmentRing{}
	r.short.Store(true)
	for _, tt := range []struct {
		name          string
		size          share
		index         int // 1 for the index
		err           error
		before, after int // in how many writes in a row
	}{
		{"packets", share{1000, 0}, 0, nil, 3, 0},
		{"the index", share{1000, 1}, 1, nil, 3, 0},
		{"a new segment", share{pcapFileHeaderSize, 1}, 0, nil, 3, 3},
		{"packets that cannot be written", share{1000, 0}, 0, os.ErrPermission, 3, 3},
	} {
		r.yields = [2]yield{{times: tt.before}, {times: tt.before}}
		if err := r.fit(tt.size, tt.index, 1, func() error { return tt.err }); !errors.Is(err, tt.err) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.err)
		}
		if got, other := r.yields[tt.index].times, r.yields[1-tt.index].times; got != tt.after || other != tt.before {
			t.Errorf("after %s it was %d times in a row, and %d for the other; want %d and %d", tt.name, got, other, tt.after, tt.before)
		}
	}
}

// The capture and its maintenance do not take the room that the other has just made.
// Until the volume has been full, the capture does not wait for an index either.
func TestRingHoldsRoomForAWrite(t *testing.T) {
	for _, tt := range []struct {
		what        string
		keep        int
		short, held bool
	}{
		{"packets", 0, false, false},
		{"packets", 0, true, true},
		{"an index", 1, false, true},
		{"an index", 1, true, true},
	} {
		r, held := &segmentRing{}, true
		r.short.Store(tt.short)
		err := r.fit(share{1, 0}, tt.keep, 1, func() error {
			if r.room.TryLock() {
				held = false
				r.room.Unlock()
			}
			return nil
		})
		if err != nil || held != tt.held {
			t.Errorf("writing %s, on a volume that has been full %v: room is held %v (%v), want %v", tt.what, tt.short, held, err, tt.held)
		}
	}
}

// The maintenance writes the index first and makes room only when that fails. An index
// that finds room there ends the row too, and none to write does not.
func TestRingYieldsEndWithAnIndex(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{})
	pc.ring.stopMaintenance(true) // it is done here instead
	capture(t, pc, 0, 100, testEpoch)
	if _, err := pc.Sync(); err != nil {
		t.Fatal(err)
	}
	maintain(t, pc)
	for _, tt := range []struct {
		name  string
		dirty bool
		want  int
	}{{"no index", false, 3}, {"an index", true, 0}} {
		pc.ring.yields = [2]yield{{times: 3}, {times: 3}}
		pc.ring.dirty = tt.dirty
		maintain(t, pc)
		if packets, index := pc.ring.yields[0].times, pc.ring.yields[1].times; packets != 3 || index != tt.want {
			t.Errorf("after %s it was %d times in a row for the index, and %d for packets; want %d and 3", tt.name, index, packets, tt.want)
		}
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Others have taken the room when they have more than three quarters of what has gone
// since pins last gave up some, and that is a quarter of what the ring has made or
// more. What was there before counts too, and what is still there does not.
func TestRingJudgesWhatOthersTook(t *testing.T) {
	const made = 100
	for _, tt := range []struct {
		before, used, left int64
		want               bool
	}{
		{0, 0, 0, true},
		{0, 0, 75, true},
		{0, 0, 76, false},
		{0, 24, 0, true},
		{0, 25, 0, false},
		{90, 47, 0, true}, // they have 143
		{90, 48, 0, false},
		{90, 0, 165, true},
		{90, 0, 166, false},
	} {
		for _, unit := range []int{inBytes, inFiles} {
			var since yield
			r := &segmentRing{}
			since.at, since.left[unit] = testEpoch, tt.before
			since.made[unit], since.used[unit] = 1000, 2000 // from earlier on
			r.made[unit], r.used[unit] = 1000+made, 2000+tt.used
			var left share
			left[unit] = tt.left
			if got := r.othersTook(since, left, unit); got != tt.want {
				t.Errorf("unit %d: %d were left and %d are made; of those the ring has used %d and %d are left: others took them %v, want %v",
					unit, tt.before, made, tt.used, tt.left, got, tt.want)
			}
			since.at = time.Time{}
			if r.othersTook(since, left, unit) {
				t.Error("others took what was made before pins ever gave up any")
			}
		}
	}
}

// For a write on a full volume the oldest segment goes first. A pin protects one
// unless pins have more than half, and those with none go before newer pinned ones.
// The newest ones that are kept for the index are those with packets.
func TestRingDeletesTheOldestForAFullVolume(t *testing.T) {
	for _, tt := range []struct {
		segments string // P pinned, - not, o open; e without packets, x open without any
		keep     int
		stuck    int // how many of the oldest
		next     int // -1 for none
		last     bool
		after    string
	}{
		{"PP--o", 0, 0, 2, false, "PP--o"},
		{"PPP-o", 0, 0, 0, false, "-PP-o"},
		{"-PPPo", 0, 0, 0, false, "-PPPo"}, // a pin goes next
		{"-PPo", 0, 0, 0, false, "-PPo"},
		{"-Po", 0, 0, 0, true, "-Po"}, // pins have no more than half then
		{"-PPPo", 0, 1, 1, true, "--PPo"},
		{"--PPPPo", 0, 2, 2, true, "---PPPo"},
		{"P-Po", 0, 0, 1, false, "P-Po"},
		{"P-PPo", 0, 0, 0, false, "--PPo"},
		{"Po", 0, 0, -1, false, "Po"},
		{"o", 0, 0, -1, false, "o"},
		{"-o", 0, 0, 0, true, "-o"},
		{"--", 1, 0, 0, true, "--"},
		{"---", 1, 0, 0, false, "---"},
		{"-", 1, 0, -1, false, "-"},
		{"PPPo", 0, 1, 1, false, "P-Po"}, // one that stays keeps its pin
		{"PPP", 1, 1, 1, true, "P-P"},
		{"PP", 1, 1, -1, false, "PP"},
		{"-e", 1, 0, 1, true, "-e"},
		{"-x", 1, 0, -1, false, "-x"},
		{"Pex", 1, 0, 1, true, "Pex"},
		{"--ex", 1, 0, 0, false, "--ex"},
		{"-eo", 1, 0, 0, false, "-eo"},
		{"-e", 0, 0, 0, false, "-e"},
	} {
		r := &segmentRing{cfg: RotationConfig{SegmentBytes: 1 << 20, PinnedBudgetBytes: 1 << 30}, now: time.Now}
		for i, kind := range tt.segments {
			s := &segment{seq: i, bytes: 1 << 20, open: kind == 'o' || kind == 'x'}
			if kind == 'e' || kind == 'x' {
				s.bytes = pcapFileHeaderSize
			}
			if kind == 'P' {
				s.pins[PinLoss] = []pinned{{reason: "loss"}}
			}
			r.segs = append(r.segs, s)
		}
		next := -1
		s, last := r.nextToGo(&roomStep{keep: tt.keep, stuck: r.segs[:tt.stuck]})
		if s != nil {
			next = s.seq
		}
		after := ""
		for i, s := range r.segs {
			switch kind := tt.segments[i]; {
			case kind == 'P' && s.pin() == PinNone:
				after += "-"
			default:
				after += string(kind)
			}
		}
		if next != tt.next || after != tt.after || (s != nil && last != tt.last) {
			t.Errorf("%s with %d stuck, and %d for the index: segment %d goes next (the last one: %v) and leaves %s; want %d, %v and %s",
				tt.segments, tt.stuck, tt.keep, next, last, after, tt.next, tt.last, tt.after)
		}
	}
}

// Clients with as many segments as each other: the oldest goes first, though
// it is a few bytes smaller than the others.
func TestRingComparesPinsInSegments(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1100, BudgetBytes: 40 * testSegBytes, PinnedBudgetBytes: 3*testSegBytes + 100})
	for i, client := range []string{"a", "a", "b", "b"} {
		at, size := testEpoch.Add(time.Duration(i)*time.Minute), 1000
		if client == "b" {
			size += 20
		}
		capture(t, pc, uint32(i), size, at)
		pc.Pin(at, at, PinLoss, "of "+client, client)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range mustIndex(t, pc).Segments {
		if s.Pinned != "" {
			got = append(got, fmt.Sprintf("%d %s", s.Seq, s.PinReason))
		}
	}
	if want := []string{"2 of a", "3 of b", "4 of b"}; !slices.Equal(got, want) {
		t.Errorf("pinned %q, want %q", got, want)
	}
}

// A segment that is pinned for loss and for a trial stays pinned for each as
// long as that has room, also in the budget of a later run.
func TestRingKeepsEachPinOfASegment(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(20), PinnedBudgetBytes: 2 * testSegBytes}
	first := startRing(t, dir, rot)
	writeSegments(t, first, 0, 1, testEpoch)
	first.Pin(testEpoch, testEpoch, PinLoss, "an upload with loss", "")
	first.Pin(testEpoch, testEpoch, PinInvestigation, "a trial", "")
	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}
	index := first.RingSummary().IndexPath
	pinned := func() IndexSegment {
		t.Helper()
		idx, err := ReadRingIndex(index)
		if err != nil {
			t.Fatal(err)
		}
		return idx.Segments[0]
	}
	if s := pinned(); s.Pinned != "investigation" || s.PinReason != "a trial" || s.LossReason != "an upload with loss" {
		t.Errorf("pinned %q (%s) and for loss (%s), want both", s.Pinned, s.PinReason, s.LossReason)
	}

	later := startRing(t, dir, rot)
	at := testEpoch.Add(time.Hour)
	writeSegments(t, later, 1, 3, at)
	later.Pin(at, at.Add(time.Hour), PinInvestigation, "more trials", "")
	if err := later.Stop(); err != nil {
		t.Fatal(err)
	}
	if s := pinned(); s.Pinned != "loss" || s.PinReason != "an upload with loss" || s.LossReason != "" {
		t.Errorf("after more trials: pinned %q (%s, %s), want for loss only", s.Pinned, s.PinReason, s.LossReason)
	}
}

// The kernel stamps packets by the wall clock, and a pin's times come from
// time.Now, which also counts on from the start of the process. After the
// clock has been set the two disagree, so all are compared as wall clock
// times.
func TestRingComparesWallClockTimes(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 1 << 30})
	defer func() { _ = pc.Stop() }()
	now := time.Now()
	if now == now.Round(0) {
		t.Skip("the wall clock's reading is the only one here")
	}
	capture(t, pc, 1, 100, now)
	pc.Pin(now, now, PinLoss, "loss", "")
	if _, err := pc.Sync(); err != nil {
		t.Fatal(err)
	}
	pc.ring.mu.Lock()
	defer pc.ring.mu.Unlock()
	seg, pin := pc.ring.segs[0], pc.ring.pins[0]
	for what, got := range map[string]time.Time{"the segment's first packet": seg.first, "its last packet": seg.last, "the pin's start": pin.from, "the pin's end": pin.to} {
		if got != got.Round(0) {
			t.Errorf("%s is %v, want the wall clock's reading only", what, got)
		}
	}
	if got := seg.pin(); got != PinLoss {
		t.Errorf("the segment is pinned %q, want loss", got)
	}
}

// The wall clock can be set while a connection lasts. Its packets are stamped
// by what the clock showed before that and after it.
func TestWallTimes(t *testing.T) {
	from := testEpoch
	at := func(d time.Duration) time.Time { return from.Add(d) }
	for _, tt := range []struct {
		what         string
		to           time.Time
		took         time.Duration
		starts, ends []time.Duration
	}{
		{"left alone", at(10 * time.Second), 10 * time.Second, []time.Duration{0}, []time.Duration{10 * time.Second}},
		{"adjusted a little", at(3601 * time.Second), time.Hour, []time.Duration{0}, []time.Duration{time.Hour}},
		{"set back an hour", at(10*time.Second - time.Hour), 10 * time.Second, []time.Duration{0, -time.Hour}, []time.Duration{10 * time.Second, 10*time.Second - time.Hour}},
		{"set ahead an hour", at(10*time.Second + time.Hour), 10 * time.Second, []time.Duration{0, time.Hour}, []time.Duration{10 * time.Second, 10*time.Second + time.Hour}},
		{"ends swapped", at(-10 * time.Second), -10 * time.Second, []time.Duration{-10 * time.Second}, []time.Duration{0}},
	} {
		got := wallTimes(from, tt.to, tt.took)
		var want []pendingPin
		for i := range tt.starts {
			want = append(want, pendingPin{from: at(tt.starts[i]), to: at(tt.ends[i])})
		}
		if !slices.EqualFunc(got, want, func(a, b pendingPin) bool { return a.from.Equal(b.from) && a.to.Equal(b.to) }) {
			t.Errorf("%s: %v, want %v", tt.what, got, want)
		}
	}
}

// Packets are stamped by the kernel, a little before or after the times that a
// pin gives, whichever of those comes first.
func TestRingPinHasAMargin(t *testing.T) {
	from, to := testEpoch, testEpoch.Add(10*time.Second)
	offsets := []time.Duration{-pinMargin - time.Second, -pinMargin, 0, 10 * time.Second, 10*time.Second + pinMargin, 11*time.Second + pinMargin}
	for way, ends := range map[string][2]time.Time{"in order": {from, to}, "swapped": {to, from}} {
		pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1100, BudgetBytes: 40 * testSegBytes})
		pc.Pin(ends[0], ends[1], PinLoss, "", "")
		for i, offset := range offsets {
			capture(t, pc, uint32(i), 1000, testEpoch.Add(offset))
		}
		if err := pc.Stop(); err != nil {
			t.Fatal(err)
		}
		var got []bool
		for _, s := range mustIndex(t, pc).Segments {
			got = append(got, s.Pinned != "")
		}
		if want := []bool{false, true, true, true, true, false}; !slices.Equal(got, want) {
			t.Errorf("%s: pinned %v, want %v", way, got, want)
		}
	}
}

// Pins wait for packets that have yet to be written, though not all of them.
func TestRingPinsWaitForPackets(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1100, BudgetBytes: 40 * testSegBytes})
	for i := range maxPendingPins + 10 {
		at := testEpoch.Add(time.Duration(i) * time.Hour)
		pc.Pin(at, at, PinLoss, "", "")
	}
	pc.ring.mu.Lock()
	waiting, first := len(pc.ring.pins), pc.ring.pins[0].to
	pc.ring.mu.Unlock()
	if want := testEpoch.Add(10*time.Hour + pinMargin); waiting != maxPendingPins || !first.Equal(want) {
		t.Errorf("%d pins wait, the first until %v; want the latest %d, from %v on", waiting, first, maxPendingPins, want)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// An index with thousands of segments has a megabyte. It is not written whole
// every two seconds because a packet came.
func TestRingWritesItsIndexSeldomWhileASegmentGrows(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1500, BudgetBytes: 1 << 20})
	pc.ring.stopMaintenance(true) // it is done here instead
	now := testEpoch
	pc.ring.now = func() time.Time { return now }
	indexed := func(id uint32, size int) (segments int, packets int64) {
		t.Helper()
		capture(t, pc, id, size, now)
		if _, err := pc.Sync(); err != nil {
			t.Fatal(err)
		}
		maintain(t, pc)
		segs := mustIndex(t, pc).Segments
		return len(segs), segs[len(segs)-1].Packets
	}
	for _, step := range []struct {
		what     string
		after    time.Duration
		size     int
		segments int
		packets  int64
	}{
		{"the first packet", 0, 100, 1, 1},
		{"another one", syncInterval, 100, 1, 1},
		{"one a minute after the last write", growthInterval, 100, 1, 3},
		{"one right after it", syncInterval, 100, 1, 3},
		{"one that opens a segment", syncInterval, 1400, 2, 1},
	} {
		now = now.Add(step.after)
		if segments, packets := indexed(1, step.size); segments != step.segments || packets != step.packets {
			t.Errorf("%s: the index has %d segments and %d packets in the last, want %d and %d", step.what, segments, packets, step.segments, step.packets)
		}
	}
	// Where files have no locks, other runs go by when it was written last.
	now = now.Add(heartbeatInterval)
	maintain(t, pc)
	if got := mustIndex(t, pc).Updated; !got.Equal(now) {
		t.Errorf("a quiet capture's index is from %v, want %v", got, now)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if segs := mustIndex(t, pc).Segments; segs[0].Packets != 4 {
		t.Errorf("at the end the first segment has %d packets in the index, want 4", segs[0].Packets)
	}
}

// A pin whose packets are still buffered in memory pins the segment those
// packets open later.
func TestRingPinAppliesToSegmentsWrittenLater(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(4)})
	writeSegments(t, pc, 0, 2, testEpoch)
	pinAt := testEpoch.Add(time.Hour)
	pc.Pin(pinAt, pinAt.Add(time.Second), PinInvestigation, "problem", "")

	capture(t, pc, 100, 1000, pinAt.Add(500*time.Millisecond))
	writeSegments(t, pc, 200, 8, testEpoch.Add(2*time.Hour))
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range mustIndex(t, pc).Segments {
		if s.Pinned != "" {
			ids, _ := readPcap(t, filepath.Join(dir, s.File))
			found = len(ids) == 1 && ids[0] == 100
		}
	}
	if !found {
		t.Fatal("the segment written after the pin was not pinned or not kept")
	}
}

// A capture that recorded nothing leaves nothing behind.
func TestRingEmptyCaptureLeavesNoFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "captures")
	pc := startRing(t, dir, RotationConfig{})
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("empty capture left %d files", len(entries))
	}
	if sum := pc.RingSummary(); sum.Segments != 0 {
		t.Fatalf("summary %+v", sum)
	}
}

// Crash safety: while a capture runs, whatever is on disk is a valid pcap
// up to the last packet written: never half a record, even when the batch
// is committed mid-flush by large packets.
func TestRingSegmentOnDiskIsValidMidCapture(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 64 << 20, BudgetBytes: 1 << 30})
	defer func() { _ = pc.Stop() }()
	for i := 0; i < 400; i++ {
		capture(t, pc, uint32(i), 9000, testEpoch.Add(time.Duration(i)*time.Millisecond))
		if i%37 == 0 {
			files := segmentFiles(t, dir)
			if len(files) == 1 {
				data, err := os.ReadFile(files[0])
				if err != nil {
					t.Fatal(err)
				}
				snap := filepath.Join(t.TempDir(), "snap.pcap")
				if err := os.WriteFile(snap, data, 0o600); err != nil {
					t.Fatal(err)
				}
				readPcap(t, snap)
			}
		}
	}
	pc.syncRing(testEpoch)
	ids, _ := readPcap(t, segmentFiles(t, dir)[0])
	if len(ids) != 400 {
		t.Fatalf("after a sync the segment holds %d packets, want 400", len(ids))
	}
}

// A failed write is cut back to the last whole record, and what it was to write
// is there to try again.
func TestRecordBatchCommitFailureKeepsRecordBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.pcap")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var b recordBatch
	_, _ = b.Write([]byte("whole"))
	if err := b.commit(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	_, _ = b.Write([]byte("next"))
	if err := b.commit(f); err == nil {
		t.Fatal("commit to a closed file succeeded")
	}
	if b.size() != 4 || b.committed != 5 {
		t.Fatalf("after failure: %d buffered, %d committed", b.size(), b.committed)
	}
	if data, _ := os.ReadFile(path); string(data) != "whole" {
		t.Fatalf("file holds %q", data)
	}
}

// After a write that failed partway, the torn record is cut off the open
// segment. Windows refuses that on a file opened for appending.
func TestOpenSegmentCanBeCutBack(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 1 << 30})
	capture(t, pc, 1, 100, testEpoch)
	paths, err := pc.Sync()
	if err != nil || len(paths) != 1 {
		t.Fatalf("Sync = %v, %v", paths, err)
	}
	if err := pc.file.Truncate(pc.batch.committed); err != nil {
		t.Errorf("the open segment cannot be cut back: %v", err)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// blockRemoval makes path impossible to delete, as a file is on Windows
// while another program reads it. The returned function ends that.
func blockRemoval(t *testing.T, path string) (unblock func()) {
	t.Helper()
	aside := path + ".aside"
	if err := os.Rename(path, aside); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "in-use"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(aside, path); err != nil {
			t.Fatal(err)
		}
	}
}

// A segment that cannot be deleted is still on disk: the ring keeps it in
// its budget and its index, deletes the next oldest in its place, and
// deletes it once it can. It used to be counted as evicted, and nothing
// looked at it again until the next run.
func TestRingKeepsASegmentItCannotDelete(t *testing.T) {
	dir := t.TempDir()
	const budget = 4
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(budget), PinnedBudgetBytes: 1})
	pc.ring.stopMaintenance(true) // it is done here instead
	writeSegments(t, pc, 0, 3, testEpoch)
	var unblock []func()
	for seq := 1; seq <= 2; seq++ {
		unblock = append(unblock, blockRemoval(t, pc.ring.segmentPath(seq)))
	}
	numbers := func(files []string) string {
		var names []string
		for _, f := range files {
			names = append(names, strings.TrimSuffix(f[len(f)-7:], ".pcap"))
		}
		return strings.Join(names, " ")
	}
	indexed := func() string {
		var files []string
		for _, seg := range mustIndex(t, pc).Segments {
			files = append(files, seg.File)
		}
		return numbers(files)
	}

	writeSegments(t, pc, 3, 6, testEpoch.Add(time.Hour))
	maintain(t, pc)
	const want = "01 02 08 09"
	if on := numbers(segmentFiles(t, dir)); on != want || indexed() != want {
		t.Errorf("on disk %s, in the index %s; want the two that are stuck and the newest: %s", on, indexed(), want)
	}
	if got := pc.RingSummary(); got.Segments != budget || got.Evicted != 9-budget {
		t.Errorf("summary: %d segments, %d evicted", got.Segments, got.Evicted)
	}

	for _, do := range unblock {
		do()
	}
	writeSegments(t, pc, 9, 2, testEpoch.Add(2*time.Hour))
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if on := numbers(segmentFiles(t, dir)); on != "08 09 10 11" || indexed() != on {
		t.Errorf("on disk %s, in the index %s, after all could be deleted; want the newest %d", on, indexed(), budget)
	}
	if got := pc.RingSummary().Evicted; got != 11-budget {
		t.Errorf("%d segments evicted, want %d", got, 11-budget)
	}
}

// An index that could not be written, on a full disk or while another
// program on Windows was reading it, is written at the next maintenance. It
// used to wait for the next change to the ring, or for half an hour.
func TestRingWritesAFailedIndexAgain(t *testing.T) {
	dir := t.TempDir()
	const budget = 5
	rot := RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(budget), PinnedBudgetBytes: 1}
	earlier := startRing(t, dir, rot)
	writeSegments(t, earlier, 0, 3, testEpoch)
	if err := earlier.Stop(); err != nil {
		t.Fatal(err)
	}
	pc := startRing(t, dir, rot)
	defer func() { _ = pc.Stop() }()
	pc.ring.stopMaintenance(true) // it is done here instead
	maintain(t, pc)

	indexes := []string{earlier.RingSummary().IndexPath, pc.RingSummary().IndexPath}
	var unblock []func()
	for _, path := range indexes {
		unblock = append(unblock, blockRemoval(t, path))
	}
	writeSegments(t, pc, 3, 4, testEpoch.Add(time.Hour))
	if err := pc.ring.maintain(false); err == nil {
		t.Error("an index that could not be written is not reported")
	}
	for _, do := range unblock {
		do()
	}
	maintain(t, pc)

	var listed, onDisk []string
	for _, path := range indexes {
		idx, err := ReadRingIndex(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, seg := range idx.Segments {
			listed = append(listed, filepath.Base(seg.File))
		}
	}
	for _, path := range segmentFiles(t, dir) {
		onDisk = append(onDisk, filepath.Base(path))
	}
	slices.Sort(listed)
	slices.Sort(onDisk)
	if len(onDisk) != budget || !slices.Equal(listed, onDisk) {
		t.Errorf("in the indexes:\n%s\non disk:\n%s\nwant the same %d", strings.Join(listed, "\n"), strings.Join(onDisk, "\n"), budget)
	}
}

// Packets captured concurrently while segments roll over, the periodic
// sync runs and pins arrive are all written exactly once.
func TestRingConcurrentWritesLoseNothing(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 16 << 10, BudgetBytes: 32 << 20})
	const writers, perWriter = 8, 3000
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				id := uint32(w*perWriter + i)
				if err := pc.CapturePacket(packet(id, 64+i%400), time.Now()); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	stop := make(chan struct{})
	var bg sync.WaitGroup
	bg.Add(1)
	go func() {
		defer bg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			pc.syncRing(time.Now())
			pc.Pin(time.Now().Add(-time.Millisecond), time.Now(), PinLoss, "test", "")
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
	close(stop)
	bg.Wait()
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}

	seen := make(map[uint32]bool, writers*perWriter)
	files := segmentFiles(t, dir)
	if len(files) < 10 {
		t.Fatalf("only %d segments: rotation did not happen under load", len(files))
	}
	for _, f := range files {
		ids, _ := readPcap(t, f)
		for _, id := range ids {
			if seen[id] {
				t.Fatalf("packet %d written twice", id)
			}
			seen[id] = true
		}
	}
	if len(seen) != writers*perWriter {
		t.Fatalf("segments hold %d packets, want %d", len(seen), writers*perWriter)
	}
	if n, _ := pc.GetStats(); n != writers*perWriter {
		t.Fatalf("GetStats counts %d packets", n)
	}
}

// The budget spans runs: a later capture adopts a finished earlier set,
// evicts its unpinned segments before its own, keeps its pins and rewrites
// its index; single-file captures retain the newest three and are
// then the first to be evicted. A live set of another capture, other
// prefixes and symlinks are left alone.
func TestRingAdoptsEarlierRuns(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(6), PinnedBudgetBytes: 2 * testSegBytes}

	for i := 0; i < 5; i++ {
		writeAgedFile(t, filepath.Join(dir, fmt.Sprintf("netsplain_server_%d.pcap", 1000+i)), 100, time.Duration(10-i)*time.Hour)
	}
	writeAgedFile(t, filepath.Join(dir, "netsplain_client_ipv4_77.pcap"), 100, 10*time.Hour)
	linked := os.Symlink(filepath.Join(dir, "netsplain_client_ipv4_77.pcap"), filepath.Join(dir, "netsplain_server_55.pcap")) == nil

	first := startRing(t, dir, rot)
	writeSegments(t, first, 0, 3, testEpoch)
	first.Pin(testEpoch.Add(10*time.Second), testEpoch.Add(10*time.Second), PinInvestigation, "trial", "")
	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}
	firstIdx := mustIndex(t, first)

	live := startRing(t, dir, RotationConfig{Prefix: rot.Prefix, SegmentBytes: 1500, BudgetBytes: 1 << 20})
	writeSegments(t, live, 500, 2, testEpoch.Add(30*time.Minute))
	liveSum := live.RingSummary()

	legacyLeft := 0
	for i := 0; i < 5; i++ {
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("netsplain_server_%d.pcap", 1000+i))); err == nil {
			legacyLeft++
		}
	}
	if legacyLeft != 3 {
		t.Fatalf("%d legacy captures left after the first run, want the newest 3", legacyLeft)
	}

	second := startRing(t, dir, rot)
	writeSegments(t, second, 100, 5, testEpoch.Add(time.Hour))
	if err := second.Stop(); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 5; i++ {
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("netsplain_server_%d.pcap", 1000+i))); err == nil {
			t.Errorf("legacy capture %d survived although the ring needed room", 1000+i)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "netsplain_client_ipv4_77.pcap")); err != nil {
		t.Error("another prefix's capture was removed")
	}
	if linked {
		if _, err := os.Lstat(filepath.Join(dir, "netsplain_server_55.pcap")); err != nil {
			t.Error("a symlink under a capture name was removed")
		}
	}

	liveSet := strings.TrimSuffix(filepath.Base(liveSum.IndexPath), indexSuffix)
	liveFiles := 0
	for _, f := range segmentFiles(t, dir) {
		if strings.HasPrefix(filepath.Base(f), liveSet+"_") {
			liveFiles++
		}
	}
	if liveFiles != 2 {
		t.Fatalf("the live set has %d segment files left, want 2", liveFiles)
	}

	idx, err := ReadRingIndex(first.RingSummary().IndexPath)
	if err != nil {
		t.Fatalf("run 1 index: %v", err)
	}
	if len(idx.Segments) != 1 || idx.Segments[0].Seq != 2 || idx.Segments[0].Pinned != "investigation" || !idx.Closed {
		t.Fatalf("run 1 index after eviction: %+v (was %+v)", idx.Segments, firstIdx.Segments)
	}
	if _, err := os.Stat(filepath.Join(dir, idx.Segments[0].File)); err != nil {
		t.Fatal("run 1's pinned segment was removed")
	}
	if sum := second.RingSummary(); sum.Earlier != 1 || sum.Segments+sum.Earlier > 6 {
		t.Fatalf("run 2 summary %+v", sum)
	}
	if err := live.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A set whose writer died without closing it is adopted (its process is
// gone, or its index went stale); a set whose index has no segment left
// is removed.
func TestRingAdoptsAbandonedSets(t *testing.T) {
	dir := t.TempDir()
	prefix := "netsplain_client_ipv4_"
	crashed := filepath.Join(dir, prefix+"20000101T000000Z-1"+indexSuffix)
	seg := filepath.Join(dir, prefix+"20000101T000000Z-1_000001.pcap")
	writeAgedFile(t, seg, 2000, 48*time.Hour)
	if _, err := writeIndexFile(crashed, RingIndex{Version: 1, Set: prefix + "20000101T000000Z-1", PID: os.Getpid(),
		Segments: []IndexSegment{{File: filepath.Base(seg), Seq: 1, Bytes: 2000, Packets: 1, Open: true}}}, isRemote); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(crashed, old, old); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, prefix+"20000102T000000Z-2"+indexSuffix)
	if _, err := writeIndexFile(empty, RingIndex{Version: 1, Closed: true}, isRemote); err != nil {
		t.Fatal(err)
	}

	pc := startRing(t, dir, RotationConfig{Prefix: prefix, SegmentBytes: 1500, BudgetBytes: ringOf(2)})
	writeSegments(t, pc, 0, 2, testEpoch)
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(seg); !os.IsNotExist(err) {
		t.Errorf("abandoned segment not evicted: %v", err)
	}
	if _, err := os.Stat(crashed); !os.IsNotExist(err) {
		t.Errorf("abandoned index not removed with its last segment: %v", err)
	}
	if _, err := os.Stat(empty); !os.IsNotExist(err) {
		t.Errorf("index of an empty set not removed: %v", err)
	}
}

// kill ends a run without its doing, as when its host crashes: the system
// closes the files of a process that ends.
func kill(t *testing.T, pc *PacketCapture) {
	t.Helper()
	pc.ring.stopMaintenance(true)
	for _, f := range []*os.File{pc.ring.lock, pc.file} {
		if f == nil {
			continue
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A run that has crashed counts in the budget of the next one, whatever it or
// those before it left behind.
func TestRingAdoptsWhatACrashLeaves(t *testing.T) {
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(4)}
	for _, tt := range []struct {
		what  string
		after func(t *testing.T, dir, index string)
	}{
		{"it crashed", func(*testing.T, string, string) {}},
		{"the next one crashed before it wrote anything", func(t *testing.T, dir, _ string) {
			next := startRing(t, dir, rot)
			if got := next.RingSummary().Earlier; got != 3 {
				t.Errorf("the next run has %d earlier segments, want 3", got)
			}
			kill(t, next)
		}},
		{"its index was lost with the power", func(t *testing.T, _, index string) {
			if err := os.Truncate(index, 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"its index was deleted", func(t *testing.T, _, index string) {
			if err := os.Remove(index); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.what, func(t *testing.T) {
			dir := t.TempDir()
			crashed := startRing(t, dir, rot)
			writeSegments(t, crashed, 0, 3, testEpoch.Add(-time.Hour))
			crashed.ring.stopMaintenance(true)
			maintain(t, crashed)
			kill(t, crashed)
			tt.after(t, dir, crashed.RingSummary().IndexPath)

			last := startRing(t, dir, rot)
			if got := last.RingSummary().Earlier; got != 3 {
				t.Errorf("%d earlier segments, want 3", got)
			}
			last.ring.stopMaintenance(true) // it is done here instead
			maintain(t, last)
			if locks, _ := filepath.Glob(filepath.Join(dir, "*"+lockSuffix)); len(locks) != 1 {
				t.Errorf("lock files %v, want that of the last run only", locks)
			}
			writeSegments(t, last, 100, 4, testEpoch.Add(time.Hour))
			if err := last.Stop(); err != nil {
				t.Fatal(err)
			}
			if n := len(segmentFiles(t, dir)); n != 4 {
				t.Errorf("%d segments on disk, want the budget's 4", n)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "*"+lockSuffix)); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
			if indexes, _ := filepath.Glob(filepath.Join(dir, "*"+indexSuffix)); len(indexes) != 1 {
				t.Errorf("%d indexes, want that of the last run only: %v", len(indexes), indexes)
			}
		})
	}
}

// A lock file with nothing else is that of a capture that is starting, or of
// one that got no further.
func TestRingRemovesOldLocksWithNothingElse(t *testing.T) {
	dir := t.TempDir()
	const prefix = "netsplain_server_"
	old := filepath.Join(dir, prefix+"20000101T000000Z-1"+lockSuffix)
	writeAgedFile(t, old, 0, 2*staleSetAge)
	starting, err := os.Create(filepath.Join(dir, prefix+"20000101T000000Z-2"+lockSuffix))
	if err != nil {
		t.Fatal(err)
	}
	defer starting.Close()
	if err := startRing(t, dir, RotationConfig{Prefix: prefix}).Stop(); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); !slices.Equal(left, []string{starting.Name()}) {
		t.Errorf("left behind: %v, want the lock file of the capture that is starting", left)
	}
}

// An index that cannot be read, and has no lock file, can be that of a running
// capture of another version.
func TestRingLeavesANewIndexItCannotRead(t *testing.T) {
	const prefix = "netsplain_server_"
	const set = prefix + "20000101T000000Z-1"
	for _, tt := range []struct {
		what string
		age  time.Duration
		mine int
	}{
		{"written now", 0, 0},
		{"written long ago", 2 * staleSetAge, 1},
	} {
		t.Run(tt.what, func(t *testing.T) {
			dir := t.TempDir()
			index := filepath.Join(dir, set+indexSuffix)
			writeAgedFile(t, index, 10, tt.age)
			writeAgedFile(t, filepath.Join(dir, set+"_000001.pcap"), 100, tt.age)
			pc := startRing(t, dir, RotationConfig{Prefix: prefix})
			if got := pc.RingSummary().Earlier; got != tt.mine {
				t.Errorf("%d earlier segments, want %d", got, tt.mine)
			}
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(index); os.IsNotExist(err) != (tt.mine == 1) {
				t.Errorf("its index afterwards: %v", err)
			}
		})
	}
}

// A capture that goes on without its index still holds its lock, and its
// segments are left alone.
func TestRingLeavesARunningCaptureWithoutItsIndex(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(4)}
	running := startRing(t, dir, rot)
	writeSegments(t, running, 0, 4, testEpoch.Add(-time.Hour))
	running.ring.stopMaintenance(true)
	if err := os.Remove(running.RingSummary().IndexPath); err != nil {
		t.Fatal(err)
	}
	other := startRing(t, dir, rot)
	if got := other.RingSummary().Earlier; got != 0 {
		t.Errorf("%d segments of the running capture were adopted", got)
	}
	writeSegments(t, other, 100, 4, testEpoch)
	if err := other.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := running.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := len(mustIndex(t, running).Segments); got != 4 || len(segmentFiles(t, dir)) != 8 {
		t.Errorf("the running capture has %d segments, and there are %d; want its 4 and 8", got, len(segmentFiles(t, dir)))
	}
}

// A capture can stop between another one's look at the directory and at its
// index. It has more segments then than the look showed.
func TestRingAdoptsWhatCameAfterTheListing(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(10)}
	stopping := startRing(t, dir, rot)
	set := stopping.ring.setID
	other := startRing(t, dir, rot)
	writeSegments(t, stopping, 0, 3, testEpoch)
	stopping.Pin(testEpoch, testEpoch, PinInvestigation, "trial", "")
	if err := stopping.Stop(); err != nil {
		t.Fatal(err)
	}
	other.ring.mu.Lock()
	other.ring.adoptSet(set, []string{set + indexSuffix, set + lockSuffix, set + "_000001.pcap"}, time.Now())
	other.ring.mu.Unlock()
	if err := other.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := other.RingSummary().Earlier; got != 3 {
		t.Errorf("%d segments adopted, want 3", got)
	}
	if segs := mustIndex(t, stopping).Segments; len(segs) != 3 || segs[0].Pinned != "investigation" {
		t.Errorf("its index afterwards: %+v, want 3 segments with the first pinned", segs)
	}
}

// Two captures that start together adopt the same earlier set, and each writes
// its index when it deletes from it.
func TestRingsThatAdoptTheSameSet(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(4)}
	earlier := startRing(t, dir, rot)
	writeSegments(t, earlier, 0, 4, testEpoch.Add(-time.Hour))
	if err := earlier.Stop(); err != nil {
		t.Fatal(err)
	}
	first, second := startRing(t, dir, rot), startRing(t, dir, rot)
	for i, pc := range []*PacketCapture{first, second} {
		writeSegments(t, pc, 100+100*i, 3-i, testEpoch) // the first needs more room
		if err := pc.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	segs := mustIndex(t, earlier).Segments
	for _, s := range segs {
		if _, err := os.Stat(filepath.Join(dir, s.File)); err != nil {
			t.Errorf("the earlier set's index has %d segments, one of which is gone: %v", len(segs), err)
		}
	}
	if len(segs) == 0 {
		t.Error("the earlier set has no segments left, want the newest")
	}
}

// What earlier runs left is deleted by age, also where they ran side by side.
func TestRingDeletesEarlierRunsByAge(t *testing.T) {
	dir := t.TempDir()
	wide := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(20)}
	a, b := startRing(t, dir, wide), startRing(t, dir, wide)
	for i, pc := range []*PacketCapture{a, b, a, b, a, b} {
		writeSegments(t, pc, i, 1, testEpoch.Add(time.Duration(i-10)*time.Minute))
	}
	for _, pc := range []*PacketCapture{a, b} {
		if err := pc.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	narrow := wide
	narrow.BudgetBytes = ringOf(3)
	last := startRing(t, dir, narrow)
	writeSegments(t, last, 100, 1, testEpoch)
	if err := last.Stop(); err != nil {
		t.Fatal(err)
	}
	var got []uint32
	for _, path := range segmentFiles(t, dir) {
		ids, _ := readPcap(t, path)
		got = append(got, ids...)
	}
	slices.Sort(got)
	if want := []uint32{4, 5, 100}; !slices.Equal(got, want) {
		t.Errorf("packets %v are left, want the newest %v", got, want)
	}
}

// Whoever finds an index can ask whether its capture runs: the lock is there
// first.
func TestRingHasItsLockBeforeItsIndex(t *testing.T) {
	dir := t.TempDir()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			indexes, _ := filepath.Glob(filepath.Join(dir, "*"+indexSuffix))
			for _, index := range indexes[max(0, len(indexes)-3):] {
				if held, known := fileIsHeld(lockPath(index)); !held {
					t.Errorf("%s is there, and its lock says held %v, known %v", filepath.Base(index), held, known)
					return
				}
			}
		}
	}()
	var rings []*segmentRing
	for range 200 {
		ring, err := openSegmentRing(RotationConfig{Dir: dir, Prefix: "netsplain_server_"})
		if err != nil {
			t.Fatal(err)
		}
		rings = append(rings, ring)
	}
	close(stop)
	<-stopped
	for _, ring := range rings {
		ring.releaseLock(true)
	}
}

// Captures that start together do not take each other for earlier ones. It takes
// many of them, each on a thread of its own, to find one between two steps of its
// start.
func TestRingsThatStartTogether(t *testing.T) {
	const together = 16
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(together))
	began := time.Now()
	for round := 0; round < 300 && time.Since(began) < 5*time.Second; round++ {
		rot := RotationConfig{Dir: t.TempDir(), Prefix: "netsplain_server_"}
		rings := make([]*segmentRing, together)
		begin := make(chan struct{})
		var starting sync.WaitGroup
		for i := range rings {
			starting.Go(func() {
				<-begin
				ring, err := openSegmentRing(rot)
				if err != nil {
					t.Error(err)
				}
				rings[i] = ring
			})
		}
		close(begin)
		starting.Wait()
		if t.Failed() {
			return
		}
		for _, ring := range rings {
			if len(ring.foreign) > 0 {
				t.Errorf("a capture has adopted %d that run", len(ring.foreign))
			}
			if _, err := ReadRingIndex(ring.indexPath); err != nil {
				t.Errorf("a capture that runs has lost its index: %v", err)
			}
		}
		for _, ring := range rings {
			ring.releaseLock(true)
		}
	}
}

// Captures end while others look for what earlier runs left, which do not go by
// an index from before the end, nor warn of one that has gone since.
func TestRingsThatEndWhileOthersStart(t *testing.T) {
	logTo(t, onLog(func(line string) { t.Errorf("logged: %s", line) }))
	cfg := RotationConfig{Dir: t.TempDir(), Prefix: "netsplain_server_"}.normalized()
	stop := make(chan struct{})
	var looking sync.WaitGroup
	for range 4 {
		looking.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				r := &segmentRing{cfg: cfg}
				if r.adoptEarlier(); len(r.foreign) > 0 {
					t.Error("a capture was adopted while it ran")
					return
				}
			}
		})
	}
	for began := time.Now(); time.Since(began) < 300*time.Millisecond && !t.Failed(); {
		r := &segmentRing{cfg: cfg, now: time.Now, started: time.Now()}
		if err := r.createSet(); err != nil {
			t.Error(err)
		}
		if err := r.maintain(true); err != nil {
			t.Errorf("the index of a capture went away while it ran: %v", err)
		}
	}
	close(stop)
	looking.Wait()
}

// A clean-up of old files, or whoever deletes the directory of a capture that
// runs, takes the lock file along. It is made again with the index.
func TestRingMakesItsLockAgain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "captures")
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(4)}
	running := startRing(t, dir, rot)
	running.ring.stopMaintenance(true) // it is done here instead
	path := lockPath(running.RingSummary().IndexPath)
	aside := filepath.Join(dir, "aside")
	if err := os.Rename(path, aside); err != nil {
		_ = running.Stop() // the directory cannot be removed either while it runs
		t.Skipf("a file that is open cannot go away here: %v", err)
	}
	writeSegments(t, running, 0, 2, testEpoch)
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if err := running.ring.maintain(false); err == nil {
		t.Error("the index was written without its directory")
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	maintain(t, running)
	if held, known := fileIsHeld(path); !held {
		t.Errorf("the lock says held %v, known %v, once the index has been written", held, known)
	}
	if held, _ := fileIsHeld(aside); held {
		t.Error("the file that was the lock is still held")
	}
	if err := running.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the lock file is there after the stop (%v)", err)
	}
}

// Whoever asks while the lock file is made again finds none, or one that is held.
func TestRingHoldsTheLockThatItMakesAgain(t *testing.T) {
	ring, err := openSegmentRing(RotationConfig{Dir: t.TempDir(), Prefix: "netsplain_server_"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { ring.releaseLock(true) }()
	path := lockPath(ring.indexPath)
	stop, stopped := make(chan struct{}), make(chan struct{})
	var asked atomic.Int64
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if held, known := fileIsHeld(path); known && !held {
				t.Error("the lock file is there, and nobody holds it")
				return
			}
			asked.Add(1)
		}
	}()
	defer func() { close(stop); <-stopped }()
	for range 300 {
		if err := os.Remove(path); err != nil {
			t.Skipf("a file that is open cannot go away here: %v", err)
		}
		for before := asked.Load(); asked.Load() < before+2 && !t.Failed(); {
			runtime.Gosched() // someone can still be looking at the old file
		}
		if ring.renewLock(); t.Failed() {
			return
		}
	}
}

// The analysis takes the segments before the first number for deleted ones. A
// number is used once its segment is there, or when its name is taken.
func TestRingNumbersItsSegments(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "captures")
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: ringOf(10)})
	pc.ring.stopMaintenance(true)
	if err := os.Rename(dir, dir+".away"); err != nil {
		_ = pc.Stop() // it cannot be removed either while the capture runs
		t.Skipf("the directory of an open file cannot go away here: %v", err)
	}
	capture(t, pc, 1, 1000, testEpoch)
	for range 5 {
		if _, err := pc.Sync(); err == nil {
			t.Fatal("writing without the directory did not fail")
		}
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []int{2, 3} {
		if err := os.WriteFile(pc.ring.segmentPath(seq), []byte("another's"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	capture(t, pc, 2, 1000, testEpoch.Add(time.Second))
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	var got []int
	for _, s := range mustIndex(t, pc).Segments {
		got = append(got, s.Seq)
	}
	if want := []int{1, 4}; !slices.Equal(got, want) {
		t.Errorf("segments %v, want %v", got, want)
	}
	for _, seq := range []int{2, 3} {
		if data, err := os.ReadFile(pc.ring.segmentPath(seq)); string(data) != "another's" {
			t.Errorf("the file that had the name of segment %d has %q now (%v)", seq, data, err)
		}
	}
}

// A server in a container has the same process number at every start. What a
// killed one leaves behind is adopted at once all the same, and what one that
// still runs has written is left alone.
func TestRingTellsADeadRunFromALiveOne(t *testing.T) {
	dir := t.TempDir()
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: ringOf(4)}
	killed := startRing(t, dir, rot)
	writeSegments(t, killed, 0, 3, testEpoch.Add(-time.Hour))
	killed.ring.stopMaintenance(true)
	maintain(t, killed)
	index := killed.RingSummary().IndexPath
	if idx := mustIndex(t, killed); idx.PID != os.Getpid() || idx.Closed || !idx.Segments[2].Open {
		t.Fatalf("not the index of a run in progress: %+v", idx)
	}

	other := startRing(t, dir, rot)
	if got := other.RingSummary().Earlier; got != 0 {
		t.Errorf("%d segments of a run in progress were adopted", got)
	}
	if err := other.Stop(); err != nil {
		t.Fatal(err)
	}

	kill(t, killed)
	next := startRing(t, dir, rot)
	if got := next.RingSummary().Earlier; got != 3 {
		t.Errorf("%d segments of the killed run were adopted, want 3", got)
	}
	next.ring.stopMaintenance(true)
	maintain(t, next)
	idx, err := ReadRingIndex(index)
	if err != nil {
		t.Fatal(err)
	}
	last := idx.Segments[len(idx.Segments)-1]
	if info, err := os.Stat(filepath.Join(dir, last.File)); err != nil || !idx.Closed || last.Open || !last.LastPacket.Equal(info.ModTime()) {
		t.Errorf("its index now: closed %v, last segment %+v; want that closed and to have grown until its file was last written (%v, %v)", idx.Closed, last, info.ModTime(), err)
	}
	writeSegments(t, next, 100, 4, testEpoch.Add(time.Hour))
	if err := next.Stop(); err != nil {
		t.Fatal(err)
	}
	if n := len(segmentFiles(t, dir)); n != 4 {
		t.Errorf("%d segments on disk, want the budget's 4", n)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*"+lockSuffix)); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func writeAgedFile(t *testing.T, path string, size int, age time.Duration) {
	t.Helper()
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func TestRotationNamesAndDefaults(t *testing.T) {
	if !isLegacyCaptureName("netsplain_server_123.pcap", "netsplain_server_") ||
		isLegacyCaptureName("netsplain_server_20000105T120000Z-1_000001.pcap", "netsplain_server_") ||
		isLegacyCaptureName("netsplain_server_.pcap", "netsplain_server_") {
		t.Error("legacy name detection")
	}
	set, seq, ok := parseSegmentName("netsplain_server_20000105T120000Z-12_000042.pcap", "netsplain_server_")
	if !ok || seq != 42 || set != "netsplain_server_20000105T120000Z-12" {
		t.Errorf("parseSegmentName = %q %d %v", set, seq, ok)
	}
	if _, _, ok := parseSegmentName("netsplain_server_123.pcap", "netsplain_server_"); ok {
		t.Error("a legacy name parsed as a segment")
	}

	c := RotationConfig{SegmentBytes: 1, BudgetBytes: 1, PinnedBudgetBytes: 1 << 40}.normalized()
	if c.SegmentBytes != minSegmentBytes || c.BudgetBytes != 2*minSegmentBytes || c.PinnedBudgetBytes != minSegmentBytes || c.RotateInterval <= 0 || c.Dir == "" {
		t.Errorf("normalized %+v", c)
	}
	// A budget of very many segments takes larger ones, so that maxSegments
	// does not hold the ring below it.
	if c := (RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 100 << 30}).normalized(); c.BudgetBytes != 100<<30 || c.BudgetBytes/c.SegmentBytes > maxSegments/2 {
		t.Errorf("a 100 GB ring of 1 MB segments: %+v", c)
	}
	if c := (RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 1 << 30}).normalized(); c.SegmentBytes != 1<<20 {
		t.Errorf("a 1 GB ring of 1 MB segments: %+v", c)
	}
	if d := DefaultServerRotation().normalized(); d != (RotationConfig{Dir: os.TempDir(), Prefix: "netsplain_server_", SegmentBytes: 32 << 20, BudgetBytes: 256 << 20, PinnedBudgetBytes: 128 << 20, RotateInterval: 5 * time.Minute}) {
		t.Errorf("server defaults changed by normalization: %+v", d)
	}
}

// A capture that sees a packet now and then closes tiny segments for months
// without coming near its budget in bytes. Their number is bounded too: the
// oldest go first, pins stay, and the index can be read back. Of the pins, the
// client with the most loses its oldest.
func TestRingBoundsTheNumberOfSegments(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 256 << 20, RotateInterval: time.Minute})
	const written = maxSegments + 100
	at := func(i int) time.Time { return testEpoch.Add(time.Duration(i) * time.Minute) }
	pc.Pin(at(5), at(5), PinInvestigation, "trial", "")
	pc.Pin(at(7), at(7), PinLoss, "loss", "a")
	// More loss pins than may be kept, all of them newer.
	pc.Pin(at(1000), at(1000+maxSegments/2), PinLoss, "loss", "b")
	for i := range written {
		capture(t, pc, uint32(i), 60, at(i))
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}

	if files := segmentFiles(t, dir); len(files) != maxSegments {
		t.Fatalf("%d segments left of %d, want the bound of %d", len(files), written, maxSegments)
	}
	segs := mustIndex(t, pc).Segments
	if len(segs) != maxSegments {
		t.Fatalf("the index lists %d segments, want %d", len(segs), maxSegments)
	}
	if segs[0].Seq != 6 || segs[0].Pinned != "investigation" {
		t.Errorf("oldest segment %d is pinned %q, want segment 6 with its investigation pin", segs[0].Seq, segs[0].Pinned)
	}
	if segs[1].Seq != 8 || segs[1].Pinned != "loss" {
		t.Errorf("segment %d is next and pinned %q, want 8 with the only pin of a client", segs[1].Seq, segs[1].Pinned)
	}
	if segs[2].Seq != 103 || segs[len(segs)-1].Seq != written {
		t.Errorf("then segments %d to %d, want 103 to %d: the oldest go first", segs[2].Seq, segs[len(segs)-1].Seq, written)
	}
	pins := 0
	for _, s := range segs {
		if s.Pinned != "" {
			pins++
		}
	}
	if pins != maxSegments/2 {
		t.Errorf("%d segments pinned, want the bound of %d", pins, maxSegments/2)
	}
}

// The pins of an earlier run hold whatever the size of its index: the one
// this test writes is larger than earlier versions could read back.
func TestRingAdoptsALargeIndex(t *testing.T) {
	dir := t.TempDir()
	const prefix = "netsplain_server_"
	const set = prefix + "20000101T000000Z-1"
	const listed = 40_000
	idx := RingIndex{Version: ringIndexVersion, Set: set, Prefix: prefix, Closed: true}
	for i := range listed {
		s := IndexSegment{File: fmt.Sprintf("%s_%06d.pcap", set, i+1), Seq: i + 1, FirstPacket: testEpoch, LastPacket: testEpoch, Bytes: 100, Packets: 1}
		if i == listed-1 {
			s.Pinned, s.PinReason = "investigation", "trial"
		}
		idx.Segments = append(idx.Segments, s)
	}
	indexPath := filepath.Join(dir, set+indexSuffix)
	if _, err := writeIndexFile(indexPath, idx, isRemote); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(indexPath); err != nil || info.Size() <= 8<<20 {
		t.Fatalf("the index has %d bytes (%v), too few to prove anything", info.Size(), err)
	}
	old := time.Now().Add(-2 * staleSetAge)
	if err := os.Chtimes(indexPath, old, old); err != nil {
		t.Fatal(err)
	}
	last := filepath.Join(dir, idx.Segments[listed-1].File)
	for _, f := range []string{filepath.Join(dir, idx.Segments[0].File), last} {
		writeAgedFile(t, f, 100, 2*staleSetAge)
	}

	pc := startRing(t, dir, RotationConfig{Prefix: prefix, SegmentBytes: 1500, BudgetBytes: ringOf(2)})
	writeSegments(t, pc, 0, 5, testEpoch.Add(time.Hour))
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(last); err != nil {
		t.Errorf("the pinned segment of the earlier run was not kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, idx.Segments[0].File)); !os.IsNotExist(err) {
		t.Errorf("its unpinned segment was kept over the budget: %v", err)
	}
	after, err := ReadRingIndex(indexPath)
	if err != nil || len(after.Segments) != 1 || after.Segments[0].Pinned != "investigation" {
		t.Errorf("its index afterwards: %+v, %v; want the one pinned segment", after, err)
	}
}

// The largest index a ring writes can be read back, with the longest file
// names and generous reasons.
func TestFullIndexCanBeReadBack(t *testing.T) {
	segs := make([]*segment, maxSegments)
	why := strings.Repeat("why ", 1000)
	for i := range segs {
		segs[i] = &segment{path: strings.Repeat("n", 255), seq: i, first: testEpoch, last: testEpoch, bytes: 1 << 40, packets: 1 << 40}
		segs[i].pins[PinLoss], segs[i].pins[PinInvestigation] = []pinned{{reason: why}}, []pinned{{reason: why}}
	}
	path := filepath.Join(t.TempDir(), "full"+indexSuffix)
	if _, err := writeIndexFile(path, RingIndex{Segments: indexSegments(segs)}, isRemote); err != nil {
		t.Fatal(err)
	}
	idx, err := ReadRingIndex(path)
	if err != nil || len(idx.Segments) != maxSegments {
		t.Fatalf("read back %v", err)
	}

	// An index over the limit is an error that says so, not a short one.
	if err := os.Truncate(path, maxIndexBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRingIndex(path); err == nil || !strings.Contains(err.Error(), "64 MB") {
		t.Errorf("an index over the limit: %v", err)
	}
}
