package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/pcapgo"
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
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 4096, BudgetBytes: 1 << 30})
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

// Over budget, the oldest segments go first and the newest stay.
func TestRingEvictsOldestFirst(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: 4 * testSegBytes, PinnedBudgetBytes: 1})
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

// A pinned segment survives eviction; the pin is in the index with its
// class and reason.
func TestRingPinSurvivesEviction(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: 4 * testSegBytes, PinnedBudgetBytes: 2 * testSegBytes})
	writeSegments(t, pc, 0, 3, testEpoch)

	pc.Pin(testEpoch.Add(10*time.Second), testEpoch.Add(10*time.Second), PinInvestigation, "investigation trial from 192.0.2.1:40000")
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
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: 10 * testSegBytes, PinnedBudgetBytes: 3 * testSegBytes})
	writeSegments(t, pc, 0, 1, testEpoch)
	pc.Pin(testEpoch, testEpoch, PinInvestigation, "trial")
	for i := 1; i <= 4; i++ {
		ts := testEpoch.Add(time.Duration(i) * time.Minute)
		writeSegments(t, pc, i, 1, ts)
		pc.Pin(ts, ts, PinLoss, fmt.Sprintf("loss %d", i))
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

// A pin whose packets are still buffered in memory pins the segment those
// packets open later.
func TestRingPinAppliesToSegmentsWrittenLater(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: 4 * testSegBytes})
	writeSegments(t, pc, 0, 2, testEpoch)
	pinAt := testEpoch.Add(time.Hour)
	pc.Pin(pinAt, pinAt.Add(time.Second), PinInvestigation, "problem")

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

// A failed write is cut back to the last whole record.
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
	_, _ = b.Write([]byte("lost"))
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

// Packets captured concurrently while segments roll over, the periodic
// sync runs and pins arrive are all written exactly once.
func TestRingConcurrentWritesLoseNothing(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 16 << 10, BudgetBytes: 1 << 30})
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
			pc.Pin(time.Now().Add(-time.Millisecond), time.Now(), PinLoss, "test")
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
	rot := RotationConfig{Prefix: "netsplain_server_", SegmentBytes: 1500, BudgetBytes: 6 * testSegBytes, PinnedBudgetBytes: 2 * testSegBytes}

	for i := 0; i < 5; i++ {
		writeAgedFile(t, filepath.Join(dir, fmt.Sprintf("netsplain_server_%d.pcap", 1000+i)), 100, time.Duration(10-i)*time.Hour)
	}
	writeAgedFile(t, filepath.Join(dir, "netsplain_client_ipv4_77.pcap"), 100, 10*time.Hour)
	linked := os.Symlink(filepath.Join(dir, "netsplain_client_ipv4_77.pcap"), filepath.Join(dir, "netsplain_server_55.pcap")) == nil

	first := startRing(t, dir, rot)
	writeSegments(t, first, 0, 3, testEpoch)
	first.Pin(testEpoch.Add(10*time.Second), testEpoch.Add(10*time.Second), PinInvestigation, "trial")
	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}
	firstIdx := mustIndex(t, first)

	live := startRing(t, dir, RotationConfig{Prefix: rot.Prefix, SegmentBytes: 1500, BudgetBytes: 1 << 30})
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
	if err := writeIndexFile(crashed, RingIndex{Version: 1, Set: prefix + "20000101T000000Z-1", PID: os.Getpid(),
		Segments: []IndexSegment{{File: filepath.Base(seg), Seq: 1, Bytes: 2000, Packets: 1, Open: true}}}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(crashed, old, old); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, prefix+"20000102T000000Z-2"+indexSuffix)
	if err := writeIndexFile(empty, RingIndex{Version: 1, Closed: true}); err != nil {
		t.Fatal(err)
	}

	pc := startRing(t, dir, RotationConfig{Prefix: prefix, SegmentBytes: 1500, BudgetBytes: 2 * testSegBytes})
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
	if d := DefaultServerRotation().normalized(); d != (RotationConfig{Dir: os.TempDir(), Prefix: "netsplain_server_", SegmentBytes: 32 << 20, BudgetBytes: 256 << 20, PinnedBudgetBytes: 128 << 20, RotateInterval: 5 * time.Minute}) {
		t.Errorf("server defaults changed by normalization: %+v", d)
	}
}
