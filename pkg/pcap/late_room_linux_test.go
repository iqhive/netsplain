package pcap

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iqhive/iqlog"
	"golang.org/x/sys/unix"
)

// holdOpen has another program read all closed segments. A volume then shows the
// room of a deleted one only once that program closes it, as ZFS does some seconds
// later. With a lease a segment cannot be cut short either, which does not help on
// every ZFS.
func holdOpen(t *testing.T, pc *PacketCapture, lease bool) (files []*os.File) {
	t.Helper()
	for _, s := range pc.ring.segs {
		if s.open {
			continue
		}
		f, err := os.Open(s.path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		if lease {
			if _, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_RDLCK); err != nil {
				t.Skipf("no leases here: %v", err)
			}
		}
		files = append(files, f)
	}
	return files
}

// sequence returns which segments are left.
func sequence(pc *PacketCapture) (left []int) {
	for _, s := range pc.ring.segs {
		left = append(left, s.seq)
	}
	return left
}

// The room of a deleted segment can take a while to show. The ring finds that out
// with the first one, and from then on it deletes no more than it has to: for
// packets, for the index and at the stop. No packet is lost.
func TestFullVolumeThatShowsRoomLate(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 600)
	files := holdOpen(t, pc, false)
	first := len(files) + 1
	for i, want := range []int{2, 3, 4} { // segments gone
		fill(t, dir)
		writeKilobytes(t, pc, 600+10*i, 10)
		if got := sequence(pc); got[0] != want+1 || got[len(got)-1] != first {
			t.Errorf("segments %v are left after write %d, want %d to %d", got, i+1, want+1, first)
		}
	}
	fill(t, dir)
	pc.ring.dirty = true // as after a pin
	maintain(t, pc)
	fill(t, dir)
	if err := pc.Stop(); err != nil {
		t.Errorf("stopping: %v", err)
	}
	if idx := mustIndex(t, pc); !idx.Closed || idx.Segments[0].Seq != 7 {
		t.Errorf("the index says closed %v, and begins with segment %d; want 7: one went for it, and one at the stop", idx.Closed, idx.Segments[0].Seq)
	}
	if n, _ := pc.GetStats(); n != 630 {
		t.Errorf("%d packets are written, want all 630", n)
	}
	// Whoever reads a segment when it goes can go on, unless the volume is late.
	for i, whole := range []bool{true, false} {
		info, err := files[i].Stat()
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Size(); (got > pc.ring.cfg.SegmentBytes/2) != whole {
			t.Errorf("segment %d has %d bytes for the program that reads it; want all of them: %v", i+1, got, whole)
		}
	}
}

// Where nothing makes the room show sooner, the ring waits for it. It deletes
// nothing more in the meantime, and loses no packet when the room comes.
func TestFullVolumeWaitsForRoom(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 600)
	before := len(sequence(pc))
	files := holdOpen(t, pc, true)
	fill(t, dir)
	time.AfterFunc(300*time.Millisecond, func() {
		for _, f := range files {
			f.Close()
		}
	})
	writeKilobytes(t, pc, 600, 10)
	if got := len(sequence(pc)); got != before-2 {
		t.Errorf("%d of %d segments are left, want two fewer: one before it knows, and one to try whether that helps", got, before)
	}
	if n, _ := pc.GetStats(); n != 610 {
		t.Errorf("%d packets are written, want all 610", n)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// The room of some segments never comes, because a snapshot of the volume holds
// them for example. The ring waits, and then goes on to the next ones until there is
// room. It loses no packet. Once the volume has shown the room of a few others at
// once, there is no use in waiting for what the next snapshot holds.
func TestFullVolumeWithRoomThatNeverComes(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 2<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 500 * time.Millisecond
	id := 0
	write := func(kilobytes int) (took time.Duration) {
		began := time.Now()
		writeKilobytes(t, pc, id, kilobytes)
		id += kilobytes
		return time.Since(began)
	}
	write(400)
	for snapshot := range 2 {
		held := len(holdOpen(t, pc, true)) // to the end of the test
		write(200)
		empty := fill(t, dir)
		before := sequence(pc)
		waited := write(10) >= pc.ring.patience
		again := write(64*(surelyPrompt+1)) >= pc.ring.patience
		if left := sequence(pc); waited != (snapshot == 0) || again || held < 2 || left[0] <= before[held-1] || len(left) < 2 {
			t.Errorf("snapshot %d of %d segments: it waits %v and then %v, want so only for the first; of segments %v it leaves %v",
				snapshot, held, waited, again, before, left)
		}
		empty()
	}
	if n, _ := pc.GetStats(); n != id {
		t.Errorf("%d packets are written, want all %d", n, id)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// An index is not worth many segments. Where the room of none of them comes, one goes
// for each try at the stop, and the capture says that it could not write the index.
func TestFullVolumeAtTheStopWithASnapshot(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 100 * time.Millisecond
	writeKilobytes(t, pc, 0, 600)
	maintain(t, pc)
	if err := pc.closeSegment(); err != nil {
		t.Fatal(err)
	}
	held := len(holdOpen(t, pc, true)) // to the end of the test
	fill(t, dir)
	if err := pc.Stop(); !isDiskFull(err) {
		t.Errorf("stopping where no room comes: %v, want that the volume is full", err)
	}
	if left := sequence(pc); held < 8 || len(left) != held-1-lastIndexTries {
		t.Errorf("of %d segments %v are left, want %d gone: one before it knows that room comes late, and one for each try", held, left, 1+lastIndexTries)
	}
}

// showLater has the volume show the room of each closed segment a while after it is
// deleted, whatever the ring does, as older versions of ZFS do.
func showLater(t *testing.T, pc *PacketCapture, segments []*segment) {
	t.Helper()
	var readers sync.WaitGroup
	t.Cleanup(readers.Wait)
	for _, s := range segments {
		f, err := os.Open(s.path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_RDLCK); err != nil {
			t.Skipf("no leases here: %v", err)
		}
		readers.Go(func() {
			defer f.Close()
			for t.Context().Err() == nil {
				var st unix.Stat_t
				if err := unix.Fstat(int(f.Fd()), &st); err != nil || st.Nlink == 0 {
					time.Sleep(pc.ring.patience / 5)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// Such a volume can have a snapshot too. The ring cannot tell which room comes later
// and which never does, so it goes on in larger steps and waits after each. It does
// not stop to wait after the first, which would cost it all it has for one write.
func TestFullVolumeThatIsLateWithASnapshot(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 2<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 500 * time.Millisecond
	const inSnapshot = 7
	id := 0
	write := func(kilobytes int) {
		writeKilobytes(t, pc, id, kilobytes)
		id += kilobytes
	}
	write(64 * inSnapshot)
	holdOpen(t, pc, true)
	held := len(pc.ring.segs) - 1
	write(1200)
	showLater(t, pc, pc.ring.segs[held:len(pc.ring.segs)-1])
	before := len(sequence(pc))
	fill(t, dir)
	began := time.Now()
	write(10) // the ring deletes one, one more, two and four, with a wait after each but the first
	if waits := time.Since(began) / pc.ring.patience; waits != 2 {
		t.Errorf("it waits %d times in vain, want 2", waits)
	}
	for range 2 {
		fill(t, dir)
		write(10)
	}
	if left := sequence(pc); held != inSnapshot || len(left) < before-held-3 {
		t.Errorf("a snapshot has %d segments, and of %d the ring has %v left; want no more than %d gone", held, before, left, held+3)
	}
	if n, _ := pc.GetStats(); n != id {
		t.Errorf("%d packets are written, want all %d", n, id)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A volume that has shown room at once can stop to do so, or it was others who gave it
// some of theirs at that moment. Then the ring deletes too many segments once. It
// loses no packet all the same, and it waits from then on.
func TestFullVolumeThatBecomesLate(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 2<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 500 * time.Millisecond
	pc.ring.late, pc.ring.prompt = true, surelyPrompt
	id := 0
	for i, most := range []int{math.MaxInt, 2, 2} {
		writeKilobytes(t, pc, id, 800)
		id += 800
		showLater(t, pc, pc.ring.segs[:len(pc.ring.segs)-1])
		before := len(sequence(pc))
		empty := fill(t, dir)
		writeKilobytes(t, pc, id, 10)
		id += 10
		if gone := before - len(sequence(pc)); gone < 1 || gone > most || pc.ring.prompt != 0 {
			t.Errorf("write %d: %d of %d segments are gone, and the volume counts as prompt %d times; want 1 to %d, and 0", i, gone, before, pc.ring.prompt, most)
		}
		empty()
	}
	if n, _ := pc.GetStats(); n != id {
		t.Errorf("%d packets are written, want all %d", n, id)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// The ring waits once for the room of a segment. When others have taken that of the
// last one, it does not wait again.
func TestFullVolumeWaitsOncePerWrite(t *testing.T) {
	if !inOwnMounts(t) { // the level of the log is for the whole process
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 500 * time.Millisecond
	writeKilobytes(t, pc, 0, 200)
	last := pc.ring.segs[2].path
	if held := holdOpen(t, pc, true); len(held) != 3 {
		t.Fatalf("there are %d closed segments, want three", len(held))
	} else {
		held[2].Close()
	}
	fill(t, dir)
	iqlog.SetLevel(iqlog.LevelDebug)
	logTo(t, onLog(func(line string) {
		if strings.Contains(line, "capture ring: removed "+last) {
			fill(t, dir)
		}
	}))
	began := time.Now()
	writeKilobytes(t, pc, 200, 10)
	if took := time.Since(began); took < pc.ring.patience || took > pc.ring.patience*3/2 {
		t.Errorf("a write takes %v, want one wait of %v", took.Round(time.Millisecond), pc.ring.patience)
	}
	_ = pc.Stop() // it finds no room
}

// A volume that shows the room of one segment at once is not late, whichever of those
// that go for a write others still read.
func TestFullVolumeThatShowsSomeRoom(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for read := range 2 {
		t.Run(fmt.Sprintf("others read segment %d", read+1), func(t *testing.T) {
			pc := startRing(t, volume(t, 1<<20), fullVolumeRing)
			pc.ring.stopMaintenance(true) // it is done here instead
			writeKilobytes(t, pc, 0, 600)
			for i, f := range holdOpen(t, pc, false) {
				if i != read {
					f.Close()
				}
			}
			size := share{100 << 10, 0}
			step := pc.ring.freeRoom(size, size, 0)
			if left := sequence(pc); left[0] != 3 || step.owed {
				t.Errorf("segments %v are left, and the volume owes the room of the others: %v; want two gone, and false", left, step.owed)
			}
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Emptying one segment brings out the room of all that were deleted before. ZFS takes
// its time for each, so for a write that needs several only the last one is emptied,
// also when all that can go are less than it needs.
func TestFullVolumeEmptiesTheLastSegment(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	const none = time.Hour
	for _, tt := range []struct {
		name            string
		kilobytes       int64
		pinned          time.Duration // from here on
		yields          int           // in a row, before
		emptied, oldest int
	}{
		{"enough", 150, none, 0, 3, 4},
		{"too little", 2000, none, 0, 9, 10},
		{"too little with pins", 2000, 34 * time.Second, 0, 9, 10},
		{"too little without what is pinned", 2000, 34 * time.Second, maxYields, 5, 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pc := startRing(t, volume(t, 1<<20), fullVolumeRing)
			pc.ring.stopMaintenance(true) // it is done here instead
			writeKilobytes(t, pc, 0, 600)
			pc.Pin(testEpoch.Add(tt.pinned), testEpoch.Add(2*time.Hour), PinLoss, "", "")
			pc.ring.late = true
			pc.ring.yields[0] = yield{at: pc.ring.now(), times: tt.yields}
			files := holdOpen(t, pc, false)
			pc.ring.freeRoom(share{1, 0}, share{tt.kilobytes << 10, 0}, 0)
			var emptied []int
			for i, f := range files {
				info, err := f.Stat()
				if err != nil {
					t.Fatal(err)
				}
				if info.Size() == 1 {
					emptied = append(emptied, i+1)
				}
			}
			if left := sequence(pc); left[0] != tt.oldest || !slices.Equal(emptied, []int{tt.emptied}) {
				t.Errorf("segments %v are left and %v are emptied, want those from %d on and only %d", left, emptied, tt.oldest, tt.emptied)
			}
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// So a write finds room where the ring has little to delete, and does not wait.
func TestFullVolumeWithLittleToDelete(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	pc := startRing(t, volume(t, 48<<10), fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.late = true
	writeKilobytes(t, pc, 0, 10)
	if err := pc.closeSegment(); err != nil {
		t.Fatal(err)
	}
	holdOpen(t, pc, false)
	began := time.Now()
	lost := writeAtOnce(t, pc, 35)
	if took := time.Since(began); lost > 0 || took > pc.ring.patience/2 || pc.RingSummary().Evicted != 1 {
		t.Errorf("%d of 35 packets are lost after %v, and %d segments are gone; want none, at once, and one", lost, took.Round(time.Millisecond), pc.RingSummary().Evicted)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// The maintenance can wait for the room of the index, and packets go on meanwhile. It
// writes only when more room shows than at its last look, and at the end: on a full
// volume a write can take long too.
func TestFullVolumeWhileTheIndexWaits(t *testing.T) {
	if !inOwnMounts(t) { // where nobody else changes how much is free
		return
	}
	pc := startRing(t, volume(t, 1<<20), fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 2 * time.Second
	pc.ring.short.Store(true)
	first, done, writes := make(chan struct{}), make(chan struct{}), 0
	go func() {
		defer close(done)
		pc.ring.room.Lock()
		defer pc.ring.room.Unlock()
		_ = pc.ring.await(func() error {
			if writes++; writes == 1 {
				close(first)
			}
			return syscall.ENOSPC
		})
	}()
	<-first
	began := time.Now()
	writeKilobytes(t, pc, 0, 10)
	if took := time.Since(began); took > pc.ring.patience/2 {
		t.Errorf("packets wait %v for the room of the index", took.Round(time.Millisecond))
	}
	<-done
	if writes > 3 { // the packets have changed how much is free
		t.Errorf("the index is written %d times, want it at the first look and at the end", writes)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// The room can show between the write that fails and the first look at the volume.
func TestFullVolumeWithRoomJustBeforeTheWait(t *testing.T) {
	if !inOwnMounts(t) { // where nobody else changes how much is free
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 10 * time.Second
	began, tries := time.Now(), 0
	pc.ring.room.Lock()
	err := pc.ring.await(func() error { // there is room all the time
		tries++
		return nil
	})
	pc.ring.room.Unlock()
	if took := time.Since(began); err != nil || tries != 1 || took > pc.ring.patience/2 {
		t.Errorf("the write runs %d times and ends after %v with %v, want it at the first look", tries, took, err)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// A segment that cannot be deleted keeps its packets, also where the ring empties
// those that it deletes. All of them would be empty after one write otherwise.
func TestFullVolumeWithSegmentsThatCannotGo(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 600)
	pc.ring.late = true
	closed := slices.Clone(pc.ring.segs[:len(pc.ring.segs)-1])
	for _, s := range closed { // what is mounted on cannot be deleted
		if err := syscall.Mount(s.path, s.path, "", syscall.MS_BIND, ""); err != nil {
			skipLiveCapture(t, "cannot mount a file here: %v", err)
		}
		t.Cleanup(func() { _ = syscall.Unmount(s.path, 0) })
	}
	empty := fill(t, dir)
	writeAtOnce(t, pc, 10)
	for _, s := range closed {
		if ids, _ := readPcap(t, s.path); int64(len(ids)) != s.packets || !slices.Contains(pc.ring.segs, s) {
			t.Errorf("segment %d has %d packets, want the %d that the ring counts", s.seq, len(ids), s.packets)
		}
	}
	empty()
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// When all of those are pinned the ring gives up two for nothing, and then stops.
// Otherwise a snapshot would cost it every pin.
func TestFullVolumeWithPinsWhoseRoomNeverComes(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 2<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.ring.patience = 200 * time.Millisecond
	pc.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", "")
	writeKilobytes(t, pc, 0, 1000)
	files := holdOpen(t, pc, true)
	fill(t, dir)
	before := len(sequence(pc))
	began := time.Now()
	const writes = 20
	for range writes {
		writeAtOnce(t, pc, 1)
	}
	if got, took := before-len(sequence(pc)), time.Since(began); got != 2 || took < pc.ring.patience || took > writes/2*pc.ring.patience {
		t.Errorf("%d of %d segments are gone after %v, want two gone after one wait of %v", got, before, took, pc.ring.patience)
	}
	for _, f := range files {
		f.Close()
	}
	writeAtOnce(t, pc, 1)
	if left := sequence(pc); left[len(left)-1] != before+1 || pc.ring.onDisk.packets == 0 {
		t.Errorf("segments %v are there, the last with %d packets on disk; want a new one with some, now that there is room", left, pc.ring.onDisk.packets)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Somebody can link segments to keep them. To delete those brings no room, so the
// ring goes on to the next one, and does not wait. The links keep all of it.
func TestFullVolumeWithLinkedSegments(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	kept := filepath.Join(dir, "kept")
	if err := os.Mkdir(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 600)
	const linked = 4
	for _, s := range pc.ring.segs[:linked] {
		if err := os.Link(s.path, filepath.Join(kept, filepath.Base(s.path))); err != nil {
			t.Fatal(err)
		}
	}
	fill(t, dir)
	began := time.Now()
	for id := 600; id < 630; id += 10 {
		writeKilobytes(t, pc, id, 10)
	}
	if took := time.Since(began); took > lateRoom/2 || pc.ring.late {
		t.Errorf("it takes %v, and the ring thinks that the volume is late: %v", took, pc.ring.late)
	}
	if left := sequence(pc); left[0] != linked+2 {
		t.Errorf("segments %v are left, want all from %d", left, linked+2)
	}
	if n, _ := pc.GetStats(); n != 630 {
		t.Errorf("%d packets are written, want all 630", n)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	packets := 0
	for _, path := range segmentFiles(t, kept) {
		ids, _ := readPcap(t, path)
		packets += len(ids)
	}
	if packets < linked*60 {
		t.Errorf("the links have %d packets, want all that were there", packets)
	}
}

// With one closed segment there is no second one to bring out its room. The ring
// waits for it then too.
func TestFullVolumeWaitsForItsOnlySegment(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 256<<10)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 70)
	files := holdOpen(t, pc, false)
	if len(files) != 1 {
		t.Fatalf("there are %d closed segments, want one", len(files))
	}
	fill(t, dir)
	time.AfterFunc(200*time.Millisecond, func() { files[0].Close() })
	writeKilobytes(t, pc, 70, 10)
	if n, _ := pc.GetStats(); n != 80 {
		t.Errorf("%d packets are written, want all 80", n)
	}
	if err := pc.Stop(); err != nil {
		t.Errorf("stopping: %v", err)
	}
}

// Another program can keep a deleted segment open for as long as it likes. The ring
// goes on without that room.
func TestFullVolumeWithOneSegmentThatOthersRead(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 600)
	for _, f := range holdOpen(t, pc, false)[1:] {
		f.Close()
	}
	fill(t, dir)
	const more = 2000
	writeKilobytes(t, pc, 600, more)
	if n, _ := pc.GetStats(); n != 600+more {
		t.Errorf("%d packets are written, want all %d", n, 600+more)
	}
	left := sequence(pc)
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if want := 600 / 64; len(left) < want-2 || !slices.IsSorted(left) {
		t.Errorf("segments %v are left, want at least %d", left, want-2)
	}
}

// Some file systems have no flush. What they took must be good enough.
func TestFlushWhereThereIsNone(t *testing.T) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if f.Sync() == nil {
		t.Error("the null device can be flushed, so this tests nothing")
	}
	if err := flush(f); err != nil {
		t.Error(err)
	}
	f.Close()
	if flush(f) == nil {
		t.Error("a closed file can be flushed")
	}
}

// The room on a volume is what files have not taken.
func TestFullVolumeRoom(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	const size = 1 << 20
	dir := volume(t, size)
	for used, want := range []share{{size, volumeFiles - 1}, {size - 100<<10, volumeFiles - 2}} { // the volume's own directory is a file too
		if free, usable, known := volumeRoom(dir); !known || free != want[inBytes] || usable != want {
			t.Errorf("after %d files: %d bytes are free, we can have %v of bytes and files (known %v); want %v", used, free, usable, known, want)
		}
		take(t, dir, 100<<10)
	}
	if free, _, known := volumeRoom(dir + "/none"); known {
		t.Errorf("%d bytes are free where nothing is", free)
	}
}

// Only NFS and SMB take a write before the server has it.
func TestNetworkDrive(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // open, and closed
		if isRemote(f) {
			t.Errorf("%s is taken for a file on a network drive", f.Name())
		}
		f.Close()
	}
	for _, tt := range []struct {
		name   string
		kind   uint32
		remote bool
	}{
		{"NFS", unix.NFS_SUPER_MAGIC, true},
		{"SMB 1", unix.CIFS_SUPER_MAGIC, true},
		{"SMB 2 and 3", unix.SMB2_SUPER_MAGIC, true},
		{"ext4", unix.EXT4_SUPER_MAGIC, false},
		{"tmpfs", unix.TMPFS_MAGIC, false},
	} {
		if isRemoteType(tt.kind) != tt.remote {
			t.Errorf("%s is taken for a network drive: %v", tt.name, !tt.remote)
		}
	}
}

// The server of a network drive can take a write and find only later that it has no
// room. So captures there are flushed, and their index too. On a local disk that
// would only cost time.
func TestFullVolumeOnANetworkDrive(t *testing.T) {
	if !inOwnMounts(t) { // flushing fails for the whole process
		return
	}
	failCalls(t, unix.SYS_FSYNC, unix.ENOSPC)
	for _, remote := range []bool{false, true} {
		where := func(*os.File) bool { return remote }
		pc, err := NewPacketCapture(CaptureConfig{OutputFile: filepath.Join(t.TempDir(), "run.pcap")})
		if err != nil {
			t.Fatal(err)
		}
		pc.remote = where
		if err := pc.Start(); isDiskFull(err) != remote {
			t.Errorf("starting a capture, on a network drive %v: %v", remote, err)
		}
		_ = pc.Stop()

		pc = startRing(t, t.TempDir(), RotationConfig{})
		pc.ring.stopMaintenance(true) // it is done here instead
		capture(t, pc, 0, 100, testEpoch)
		if _, err := pc.Sync(); err != nil {
			t.Fatal(err)
		}
		pc.ring.remote = where
		if _, err := pc.ring.writeIndexes(true); isDiskFull(err) != remote {
			t.Errorf("writing the index, on a network drive %v: %v", remote, err)
		}
		_ = pc.Stop()
	}
}
