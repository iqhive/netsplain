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
// apart, starting at start.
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
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1500, BudgetBytes: 4 * testSegBytes})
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

func TestRingSegmentOnDiskIsValidMidCapture(t *testing.T) {
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 64 << 20, BudgetBytes: 1 << 30})
	defer pc.Stop()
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

// Packets captured concurrently while segments roll over, the periodic
// sync runs are all written exactly once.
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

	c := RotationConfig{SegmentBytes: 1, BudgetBytes: 1}.normalized()
	if c.SegmentBytes != minSegmentBytes || c.BudgetBytes != 2*minSegmentBytes || c.RotateInterval <= 0 || c.Dir == "" {
		t.Errorf("normalized %+v", c)
	}
	if d := DefaultServerRotation().normalized(); d != (RotationConfig{Dir: os.TempDir(), Prefix: "netsplain_server_", SegmentBytes: 32 << 20, BudgetBytes: 256 << 20, RotateInterval: 5 * time.Minute}) {
		t.Errorf("server defaults changed by normalization: %+v", d)
	}
}
