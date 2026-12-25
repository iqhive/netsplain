package pcap

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/iqhive/iqlog"
	"golang.org/x/sys/unix"
)

// fullVolumeRing writes small segments and may take far more than the volumes
// of these tests have.
var fullVolumeRing = RotationConfig{SegmentBytes: 64 << 10, BudgetBytes: 16 << 20}

// volumeFiles is how many files and directories there can be on a volume.
const volumeFiles = 64

// inOwnMounts is inOwnNamespaces for a test that mounts volumes.
func inOwnMounts(t *testing.T) bool {
	t.Helper()
	return inOwnNamespaces(t, syscall.CLONE_NEWNS)
}

// volume mounts a volume with room for size bytes and returns its directory.
func volume(t *testing.T, size int) string {
	t.Helper()
	dir := t.TempDir()
	// Without this, root's mounts can show up outside too.
	err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")
	if err == nil {
		err = syscall.Mount("tmpfs", dir, "tmpfs", 0, fmt.Sprintf("size=%d,nr_inodes=%d", size, volumeFiles))
	}
	if err != nil {
		skipLiveCapture(t, "cannot mount a volume here: %v", err)
	}
	t.Cleanup(func() {
		if err := syscall.Unmount(dir, 0); err != nil {
			t.Error(err)
		}
	})
	return dir
}

// take has another program write up to size bytes to a file, as far as there is
// room, and returns how many.
func take(t *testing.T, dir string, size int) (taken int) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, "of others"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for taken < size && err == nil {
		var n int
		n, err = f.Write(make([]byte, 4096))
		taken += n
	}
	if err != nil && !errors.Is(err, syscall.ENOSPC) {
		t.Fatal(err)
	}
	return taken
}

// fill leaves no room on the volume, also when it is called again. The returned
// function gives back all that others took.
func fill(t *testing.T, dir string) (empty func()) {
	t.Helper()
	take(t, dir, math.MaxInt)
	return func() {
		if err := os.Remove(filepath.Join(dir, "of others")); err != nil {
			t.Fatal(err)
		}
	}
}

// useUpFiles makes files until the volume has no room for another one. The
// returned function deletes one of them.
func useUpFiles(t *testing.T, dir string) (removeOne func()) {
	t.Helper()
	ofOthers := func(i int) string { return filepath.Join(dir, fmt.Sprintf("of others %d", i)) }
	for i := range volumeFiles + 1 {
		err := os.WriteFile(ofOthers(i), nil, 0o600)
		if errors.Is(err, syscall.ENOSPC) {
			break
		}
		if err != nil || i == volumeFiles {
			t.Fatalf("there is room for more than %d files: %v", i, err)
		}
	}
	return func() {
		if err := os.Remove(ofOthers(0)); err != nil {
			t.Fatal(err)
		}
	}
}

// writeKilobytes captures packets of a kilobyte, ten a second, and has them
// written every few of them.
func writeKilobytes(t *testing.T, pc *PacketCapture, first, count int) {
	t.Helper()
	for id := first; id < first+count; id++ {
		capture(t, pc, uint32(id), 1024-int(pcapRecordHeaderSize), testEpoch.Add(time.Duration(id)*100*time.Millisecond))
		if id%10 == 9 {
			_, _ = pc.Sync() // the totals say what it could not write
		}
	}
}

// packetsIn returns what the segments in dir hold, in order.
func packetsIn(t *testing.T, dir string) (ids []uint32) {
	t.Helper()
	for _, path := range segmentFiles(t, dir) {
		in, _ := readPcap(t, path)
		ids = append(ids, in...)
	}
	return ids
}

// wantPackets checks that the segments in dir hold all of count packets from
// first on.
func wantPackets(t *testing.T, dir string, first, count uint32) {
	t.Helper()
	ids := packetsIn(t, dir)
	for id := first; id < first+count; id++ {
		if !slices.Contains(ids, id) {
			t.Fatalf("packet %d is missing; those left are %v", id, ids)
		}
	}
}

// A volume can be smaller than the budget. The ring keeps the newest packets
// that fit there and loses none, and pins keep up to half of the room.
func TestFullVolumeKeepsTheNewestPackets(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for _, pinned := range []bool{false, true} {
		t.Run(fmt.Sprintf("pinned %v", pinned), func(t *testing.T) {
			dir := volume(t, 1<<20)
			pc := startRing(t, dir, fullVolumeRing)
			if pinned {
				pc.Pin(testEpoch, testEpoch.Add(90*time.Second), PinLoss, "", "")
			}
			const count = 5000
			writeKilobytes(t, pc, 0, count)
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
			if n, _ := pc.GetStats(); n != count {
				t.Errorf("%d packets were written, want all %d", n, count)
			}
			ids := packetsIn(t, dir)
			newest := 0
			for newest < len(ids) && ids[len(ids)-1-newest] == uint32(count-1-newest) {
				newest++
			}
			others := len(ids) - newest
			switch {
			case !pinned && (newest < 850 || others != 0):
				t.Errorf("the newest %d packets and %d others are left; there is room for the newest 850", newest, others)
			case pinned && (newest < 400 || others < 350 || others > 512):
				t.Errorf("the newest %d packets and %d pinned ones are left; there is room for 400 and 350 to 512", newest, others)
			}
		})
	}
}

// Where a volume has no room for one whole segment, the open one ends early
// and makes room for the next.
func TestFullVolumeSmallerThanASegment(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 256<<10)
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 4 << 20, BudgetBytes: 16 << 20})
	const count = 3000
	writeKilobytes(t, pc, 0, count)
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	// What the volume has no room for at the end of a segment is lost.
	if n, _ := pc.GetStats(); n < count*9/10 {
		t.Errorf("%d packets of %d were written", n, count)
	}
	if ids := packetsIn(t, dir); len(ids) == 0 || ids[len(ids)-1] < count-20 {
		t.Errorf("%d packets are left, want the newest ones: %v", len(ids), ids[max(0, len(ids)-1):])
	}
}

// The maintenance can delete the segments that the capture is about to delete.
// There is room then, and no packet is lost.
func TestFullVolumeWhileTheMaintenanceDeletes(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for _, between := range []bool{false, true} {
		t.Run(fmt.Sprintf("between two segments %v", between), func(t *testing.T) {
			dir := volume(t, 1<<20)
			pc := startRing(t, dir, fullVolumeRing)
			pc.ring.stopMaintenance(true) // it is done here instead
			const count = 800
			writeKilobytes(t, pc, 0, count)
			if between {
				if err := pc.closeSegment(); err != nil {
					t.Fatal(err)
				}
			}
			fill(t, dir)
			left := -1
			logTo(t, onLog(func(line string) {
				switch {
				case strings.Contains(line, "has no room for the"): // it says so before it deletes any
					pc.ring.evict(0)
					left = len(segmentFiles(t, dir))
				case strings.Contains(line, "packets"):
					t.Errorf("it logs %q", line)
				}
			}))
			writeKilobytes(t, pc, count, 10)
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
			if n, _ := pc.GetStats(); n != count+10 || left < 0 || left > 1 {
				t.Errorf("%d packets were written, want all %d (the maintenance has left %d segments)", n, count+10, left)
			}
		})
	}
}

// Another program can be faster than the ring, and take the room that it has
// just made. The ring makes some more, and no packet is lost.
func TestFullVolumeWhereOthersAreFaster(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	const count = 800
	writeKilobytes(t, pc, 0, count)
	fill(t, dir)
	iqlog.SetLevel(iqlog.LevelDebug)
	faster := 0
	logTo(t, onLog(func(line string) {
		if strings.Contains(line, "capture ring: removed") && faster < 3 {
			faster++
			fill(t, dir)
		}
	}))
	writeKilobytes(t, pc, count, 10)
	if n, _ := pc.GetStats(); n != count+10 || faster != 3 {
		t.Errorf("%d packets were written, want all %d (others took the room %d times)", n, count+10, faster)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// With nothing left that can be deleted, packets are lost and the capture goes
// on. Windows does not delete a segment that another program reads.
func TestFullVolumeWithNothingToDelete(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 100)
	unblock := blockRemoval(t, pc.ring.segmentPath(1))
	empty := fill(t, dir)
	const lost = 10 // one of them would still fit into the last block of the file
	for id := range lost {
		capture(t, pc, uint32(100+id), 1000, testEpoch.Add(10*time.Second))
	}
	tried := make(chan error)
	go func() {
		_, err := pc.Sync()
		tried <- err
	}()
	select {
	case err := <-tried:
		if !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("writing to a full volume: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it goes on trying to delete a segment that it cannot")
	}
	empty()
	unblock()
	writeKilobytes(t, pc, 100+lost, 100)
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	if n, _ := pc.GetStats(); n != 200 {
		t.Errorf("%d packets were written, want 200 and not the %d", n, lost)
	}
	wantPackets(t, dir, 100+lost, 100)
}

// Pins can come between the maintenance and a write that finds the volume full.
// What they have over their budget goes then, and no packet is lost.
func TestFullVolumeWithPinsOverTheirBudget(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	rot := fullVolumeRing
	rot.PinnedBudgetBytes = 4 * rot.SegmentBytes
	pc := startRing(t, dir, rot)
	pc.ring.stopMaintenance(true) // it does not get to run
	written := 500
	writeKilobytes(t, pc, 0, written)
	for _, client := range []string{"a", "b", "c"} {
		fill(t, dir)
		pc.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", client)
		writeKilobytes(t, pc, written, 10)
		written += 10
		if n, _ := pc.GetStats(); n != written {
			t.Fatalf("after the pin of %s: %d packets are written, want all %d", client, n, written)
		}
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Pins, packets, the maintenance and other programs come in any order. Whatever
// it is, a packet is lost only while the ring has nothing to delete but pins,
// none is where no other program takes room, and the index says at the end what
// is left.
func TestFullVolumeInAnyOrder(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for seed := range uint64(60) {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			random := rand.New(rand.NewPCG(seed, 0)) // the same in every run
			dir := volume(t, 512<<10)
			rot := RotationConfig{SegmentBytes: 8 << 10 << random.IntN(4), BudgetBytes: 4 << 20}
			rot.PinnedBudgetBytes = rot.SegmentBytes * int64(1+random.IntN(8))
			pc := startRing(t, dir, rot)
			pc.ring.stopMaintenance(true) // it is done here instead
			now := testEpoch
			pc.ring.now = func() time.Time { return now }
			alone := seed%2 == 0
			take(t, dir, 0) // others keep their file, but not always what is in it
			giveBack := func() {
				if err := os.Truncate(filepath.Join(dir, "of others"), 0); err != nil {
					t.Fatal(err)
				}
			}
			sent, lost := 0, 0
			for range 300 {
				switch random.IntN(10) {
				case 0, 1:
					from := testEpoch.Add(time.Duration(random.IntN(sent+1)) * 100 * time.Millisecond)
					pc.Pin(from, from.Add(time.Duration(random.IntN(20))*time.Second), PinLoss+PinClass(random.IntN(2)), "", fmt.Sprint(random.IntN(3)))
				case 2, 3:
					_ = pc.ring.maintain(false) // the index can fail to find room
				case 4:
					if !alone {
						take(t, dir, random.IntN(512<<10))
					}
				case 5:
					giveBack()
				case 6:
					now = now.Add(time.Duration(random.IntN(300)) * time.Second)
				default:
					closed := slices.DeleteFunc(slices.Clone(pc.ring.segs), func(s *segment) bool { return s.open })
					for range 1 + random.IntN(60) {
						_ = pc.CapturePacket(packet(uint32(sent), 1000), testEpoch.Add(time.Duration(sent)*100*time.Millisecond))
						sent++
					}
					_, _ = pc.Sync() // the totals say what it could not write
					n, _ := pc.GetStats()
					for _, s := range closed {
						if n+lost < sent && s.pin() == PinNone && slices.Contains(pc.ring.segs, s) {
							t.Fatalf("%d of %d packets are lost, and segment %d is still there without a pin", sent-n, sent, s.seq)
						}
					}
					lost = sent - n
				}
			}
			if alone && lost > 0 {
				t.Errorf("%d of %d packets are lost", lost, sent)
			}
			giveBack()
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
			var listed []string
			for _, s := range mustIndex(t, pc).Segments {
				listed = append(listed, filepath.Join(dir, s.File))
			}
			if left := segmentFiles(t, dir); !slices.Equal(listed, left) {
				t.Errorf("the index lists %v, and %v are left", listed, left)
			}
		})
	}
}

// With nobody else on the volume no packet is lost, however much is pinned and
// whatever the size of a batch and of a segment.
func TestFullVolumeWithEverythingPinned(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for batch := 10; batch <= 70; batch += 10 {
		t.Run(fmt.Sprintf("%d KB at once", batch), func(t *testing.T) {
			pc := startRing(t, volume(t, 1<<20), fullVolumeRing)
			pc.ring.stopMaintenance(true) // it is done here instead
			sent := 0
			for range 3000 / batch {
				pc.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", "")
				for range batch {
					capture(t, pc, uint32(sent), 1008, testEpoch.Add(time.Duration(sent)*time.Millisecond))
					sent++
				}
				if _, err := pc.Sync(); err != nil {
					t.Errorf("after %d packets: %v", sent, err)
				}
				_ = pc.ring.maintain(false) // the index can fail to find room
			}
			if n, _ := pc.GetStats(); n != sent {
				t.Errorf("%d of %d packets are written", n, sent)
			}
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// failToClose has the system say that the volume is full when f is closed. It
// applies to the whole process from then on.
func failToClose(t *testing.T, f *os.File) {
	t.Helper()
	const load, equal, result = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_RET | unix.BPF_K
	rules := []unix.SockFilter{ // of struct seccomp_data: the number of the call, and its first argument
		{Code: load, K: 0}, {Code: equal, K: unix.SYS_CLOSE, Jf: 3},
		{Code: load, K: 16}, {Code: equal, K: uint32(f.Fd()), Jf: 1},
		{Code: result, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSPC)},
		{Code: result, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(rules)), Filter: &rules[0]}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		skipLiveCapture(t, "cannot make closing a file fail here: %v", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program))); errno != 0 {
		skipLiveCapture(t, "cannot make closing a file fail here: %v", errno)
	}
}

// Over NFS it can take until a file is closed that the volume turns out to be
// full. As many segments go then as the next one needs. After the last one, at
// the stop, none goes.
func TestFullVolumeFoundWhenASegmentIsClosed(t *testing.T) {
	if !inOwnMounts(t) { // which runs it in a process of its own
		return
	}
	const full = 63 // packets of a kilobyte
	for _, tt := range []struct {
		segments []int // how many packets are in each
		stop     bool
		left     []int
	}{
		{[]int{full - 5, full, full, full}, false, []int{2, 3, 4, 5}}, // as after large packets
		{[]int{1, 1, full, full, full}, false, []int{4, 5, 6}},
		{[]int{full, full, full, full}, true, []int{1, 2, 3, 4}},
	} {
		t.Run(fmt.Sprintf("%d packets, at the stop %v", tt.segments, tt.stop), func(t *testing.T) {
			dir := t.TempDir()
			pc := startRing(t, dir, fullVolumeRing)
			pc.ring.stopMaintenance(true) // it is done here instead
			id := 0
			for i, packets := range tt.segments {
				if i > 0 {
					if err := pc.closeSegment(); err != nil {
						t.Fatal(err)
					}
				}
				writeKilobytes(t, pc, id, packets)
				if _, err := pc.Sync(); err != nil {
					t.Fatal(err)
				}
				id += packets
			}
			failToClose(t, pc.file)
			if !tt.stop {
				if err := pc.closeSegment(); !errors.Is(err, syscall.ENOSPC) {
					t.Errorf("closing a segment: %v", err)
				}
				writeKilobytes(t, pc, id, 50)
			}
			if err := pc.Stop(); errors.Is(err, syscall.ENOSPC) != tt.stop {
				t.Errorf("stopping: %v", err)
			}
			var left []int
			for _, s := range mustIndex(t, pc).Segments {
				left = append(left, s.Seq)
			}
			if !slices.Equal(left, tt.left) {
				t.Errorf("segments %v are left, want %v", left, tt.left)
			}
		})
	}
}

// Windows does not delete a file that another program reads. Where that is an old
// large segment, small ones go for a write as it needs them, and the newest one
// does not go for the index.
func TestFullVolumeWithAFileInUse(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 60)
	for id := range 5 {
		if err := pc.closeSegment(); err != nil {
			t.Fatal(err)
		}
		writeKilobytes(t, pc, 69+10*id, 1)
	}
	maintain(t, pc)
	blockRemoval(t, pc.ring.segmentPath(1))
	left := func() (left []int) {
		for _, s := range pc.ring.segs {
			left = append(left, s.seq)
		}
		return left
	}
	fill(t, dir)
	writeKilobytes(t, pc, 120, 10) // three blocks
	if want := []int{1, 5, 6}; !slices.Equal(left(), want) {
		t.Errorf("segments %v are left after a write of 10 KB, want %v", left(), want)
	}
	fill(t, dir)
	if err := pc.Stop(); err != nil {
		t.Errorf("stopping: %v", err)
	}
	if want := []int{1, 6}; !slices.Equal(left(), want) {
		t.Errorf("segments %v are left after the stop, want %v", left(), want)
	}
}

// What pins give up can be in use too. They give up the next one then, since no
// other program has taken the room.
func TestFullVolumeWithAPinnedFileInUse(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", "")
	writeKilobytes(t, pc, 0, 500)
	blockRemoval(t, pc.ring.segmentPath(1))
	fill(t, dir)
	writeKilobytes(t, pc, 500, 50)
	if n, _ := pc.GetStats(); n != 550 {
		t.Errorf("%d packets are written, want all 550", n)
	}
	var pinned []int
	for _, s := range pc.ring.segs {
		if s.pin() != PinNone {
			pinned = append(pinned, s.seq)
		}
	}
	if want := []int{3, 4, 5, 6, 7, 8, 9}; !slices.Equal(pinned, want) {
		t.Errorf("segments %v are pinned, want %v", pinned, want)
	}
	_ = pc.Stop() // the index can fail to find room
}

// The capture can close a segment while its maintenance makes room for the index.
// No other one goes for that.
func TestFullVolumeWhereASegmentClosesMeanwhile(t *testing.T) {
	if !inOwnMounts(t) { // the level of the log is for the whole process
		return
	}
	pc := startRing(t, t.TempDir(), fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	writeKilobytes(t, pc, 0, 200)
	iqlog.SetLevel(iqlog.LevelDebug)
	closed := false
	logTo(t, onLog(func(line string) {
		if strings.Contains(line, "capture ring: removed") && !closed {
			closed = true
			if err := pc.closeSegment(); err != nil {
				t.Error(err)
			}
		}
	}))
	pc.ring.freeRoom(1, 1)
	if got := pc.RingSummary(); !closed || got.Segments != 3 || got.Evicted != 1 {
		t.Errorf("%d segments are left and %d have gone, want 3 and 1", got.Segments, got.Evicted)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Another program can take whatever the ring deletes. The pins do not all go
// that way: they give up two segments, and then one after each pause.
func TestFullVolumeThatOthersKeepFull(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	const pinned = 350            // packets
	pc.Pin(testEpoch, testEpoch.Add(pinned*100*time.Millisecond), PinLoss, "", "")
	writeKilobytes(t, pc, 0, 700)
	before := pc.RingSummary().Pinned
	for pauses := range 3 {
		pc.ring.now = func() time.Time { return testEpoch.Add(time.Duration(pauses) * pinPause) }
		for range 10 {
			fill(t, dir)
			_ = pc.CapturePacket(packet(0, 1000), testEpoch.Add(2*time.Minute))
			_, _ = pc.Sync()
			_ = pc.ring.maintain(false)
		}
		if got := pc.RingSummary().Pinned; got != before-2-pauses {
			t.Errorf("after %d pauses %d of %d segments are pinned, want two fewer and one for each pause", pauses, got, before)
		}
	}
	wantPackets(t, dir, pinned-50, 50)
	if err := pc.Stop(); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("stopping with pinned segments and a full volume: %v", err)
	}
}

// Others can also take room once and keep it. The ring goes on with what is
// left and loses no packet, and its pins keep half of that.
func TestFullVolumeWithLessRoomForGood(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	pc.Pin(testEpoch, testEpoch.Add(45*time.Second), PinLoss, "", "")
	id := 1000
	writeKilobytes(t, pc, 0, id)
	before := pc.RingSummary().PinnedBytes
	for others := 600 << 10; others > 0; id += 10 {
		others -= take(t, dir, min(others, 32<<10))
		writeKilobytes(t, pc, id, 10)
	}
	const more = 2000
	writeKilobytes(t, pc, id, more)
	id += more
	if n, _ := pc.GetStats(); n != id {
		t.Errorf("%d packets were written, want all %d", n, id)
	}
	sum := pc.RingSummary()
	if half := sum.Bytes / 2; before < half || sum.PinnedBytes < half-64<<10 || sum.PinnedBytes > half+64<<10 {
		t.Errorf("%d KB are pinned, of %d KB before; want about half of the %d KB that there are", sum.PinnedBytes>>10, before>>10, sum.Bytes>>10)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
	wantPackets(t, dir, uint32(id-100), 100)
}

// The segments of a server with little traffic can be smaller than what the
// index says about each. A few of them go for the index, so that the next run
// finds what this one has pinned, however it ends.
func TestFullVolumeOfAQuietServer(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for _, killed := range []bool{false, true} {
		t.Run(fmt.Sprintf("killed %v", killed), func(t *testing.T) {
			dir := volume(t, 32*blockSize)
			rot := RotationConfig{SegmentBytes: 64 << 10, BudgetBytes: 16 << 20, RotateInterval: time.Minute}
			pc := startRing(t, dir, rot)
			pc.ring.stopMaintenance(true) // it is done here instead, whenever a segment ends
			now := testEpoch
			pc.ring.now = func() time.Time { return now }
			const count = 100
			for i := range count {
				capture(t, pc, uint32(i), 100, now)
				if _, err := pc.Sync(); err != nil {
					t.Fatal(err)
				}
				if i == count-5 {
					pc.Pin(now, now, PinLoss, "", "")
				}
				now = now.Add(time.Minute)
				pc.syncRing(now)
				maintain(t, pc)
			}
			left := len(segmentFiles(t, dir))
			if idx := mustIndex(t, pc); left < 20 || len(idx.Segments) != left {
				t.Errorf("%d segments are left and %d in the index, want them all there, and at least 20 of the %d that the volume has room for", left, len(idx.Segments), 32)
			}
			switch {
			case killed:
				kill(t, pc)
			default:
				if err := pc.Stop(); err != nil {
					t.Fatal(err)
				}
			}
			next := startRing(t, dir, rot)
			if got := len(next.ring.claimsLocked(PinLoss, 0)); got != 1 {
				t.Errorf("%d segments are pinned in the next run, want 1", got)
			}
			if err := next.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Others can take the room that is made for the index too. No segment goes for
// it at most tries, and pins wait longer.
func TestFullVolumeThatOthersKeepFromTheIndex(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for pinned, gone := range map[bool]int{false: 4, true: 2} {
		t.Run(fmt.Sprintf("pinned %v", pinned), func(t *testing.T) {
			dir := volume(t, 1<<20)
			pc := startRing(t, dir, fullVolumeRing)
			pc.ring.stopMaintenance(true) // it is done here instead
			writeKilobytes(t, pc, 0, 500)
			if pinned {
				pc.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", "")
			}
			before := len(segmentFiles(t, dir))
			var empty func()
			for second := range 200 {
				pc.ring.now = func() time.Time { return testEpoch.Add(time.Duration(second) * time.Second) }
				pc.ring.dirty = true // as after a pin
				empty = fill(t, dir)
				_ = pc.ring.maintain(false)
			}
			if got := len(segmentFiles(t, dir)); got != before-gone {
				t.Errorf("%d of %d segments are left after 200 s, want %d fewer", got, before, gone)
			}
			empty()
			if err := pc.Stop(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A server with little traffic has many small segments, and an index that is
// larger than each of them. As many go for it as it needs.
func TestFullVolumeWithALargeIndex(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	pc := startRing(t, dir, fullVolumeRing)
	pc.ring.stopMaintenance(true) // it is done here instead
	const segments = 40           // of one packet
	for id := range segments {
		writeKilobytes(t, pc, 10*id+9, 1)
		if err := pc.closeSegment(); err != nil {
			t.Fatal(err)
		}
	}
	fill(t, dir)
	if err := pc.Stop(); err != nil {
		t.Errorf("stopping: %v", err)
	}
	if idx := mustIndex(t, pc); !idx.Closed || len(idx.Segments) != segments-3 {
		t.Errorf("the index says closed %v and lists %d segments, want %d: it needs three blocks", idx.Closed, len(idx.Segments), segments-3)
	}
}

// A capture that cannot write its index still shows others that it goes on: by
// its lock, and where files cannot be locked by the age of the index.
func TestFullVolumeOfARunningCapture(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for _, locks := range []bool{true, false} {
		t.Run(fmt.Sprintf("locks %v", locks), func(t *testing.T) {
			dir := volume(t, 1<<20)
			pc := startRing(t, dir, fullVolumeRing)
			pc.ring.stopMaintenance(true) // it is done here instead
			writeKilobytes(t, pc, 0, 50)
			maintain(t, pc)
			index := pc.RingSummary().IndexPath
			if locks {
				if err := os.Remove(lockPath(index)); err != nil {
					t.Fatal(err)
				}
			} else {
				pc.ring.releaseLock(true)
			}
			old := time.Now().Add(-2 * staleSetAge)
			if err := os.Chtimes(index, old, old); err != nil {
				t.Fatal(err)
			}
			empty := fill(t, dir)
			pc.Pin(testEpoch, testEpoch, PinLoss, "", "")
			if err := pc.ring.maintain(false); !errors.Is(err, syscall.ENOSPC) {
				t.Errorf("writing the index without room for it: %v", err)
			}
			other := startRing(t, dir, fullVolumeRing)
			if got := other.RingSummary().Earlier; got != 0 {
				t.Errorf("another run has adopted %d segments of one that goes on", got)
			}
			empty()
			for _, run := range []*PacketCapture{other, pc} {
				if err := run.Stop(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// A capture that crashed can leave a full volume. The next one deletes nothing
// for its start, and goes on once there are packets.
func TestFullVolumeAtTheStart(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	crashed := startRing(t, dir, fullVolumeRing)
	writeKilobytes(t, crashed, 0, 800)
	kill(t, crashed)
	left := len(segmentFiles(t, dir))
	empty := fill(t, dir)

	next := startRing(t, dir, fullVolumeRing)
	next.ring.stopMaintenance(true) // it is done here instead
	_ = next.ring.maintain(false)
	if idx, err := ReadRingIndex(next.RingSummary().IndexPath); err == nil {
		t.Errorf("its index is %+v, on a volume without room for it", idx)
	}
	empty()
	maintain(t, next)
	mustIndex(t, next)
	fill(t, dir)
	other := startRing(t, dir, fullVolumeRing)
	if err := other.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := next.RingSummary().Earlier; got != left || len(segmentFiles(t, dir)) != left {
		t.Errorf("%d segments of the crashed capture are adopted and %d are there, want all %d", got, len(segmentFiles(t, dir)), left)
	}
	writeKilobytes(t, next, 1000, 100)
	maintain(t, next)
	if segs := mustIndex(t, next).Segments; len(segs) < 2 {
		t.Errorf("its index has %d segments, want those of its 100 packets", len(segs))
	}
	if err := next.Stop(); err != nil {
		t.Fatal(err)
	}
	wantPackets(t, dir, 1000, 100)
}

// A volume can also have no room for another file. A capture that starts there
// makes it for its lock file and its index, and goes on.
func TestFullVolumeWithoutRoomForAFile(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for _, pinned := range []bool{false, true} {
		t.Run(fmt.Sprintf("pinned %v", pinned), func(t *testing.T) {
			dir := volume(t, 1<<20)
			earlier := startRing(t, dir, fullVolumeRing)
			writeKilobytes(t, earlier, 0, 500)
			if pinned {
				earlier.Pin(testEpoch, testEpoch.Add(time.Hour), PinLoss, "", "")
			}
			if err := earlier.Stop(); err != nil {
				t.Fatal(err)
			}
			left := len(segmentFiles(t, dir))
			removeOne := useUpFiles(t, dir)
			next := startRing(t, dir, fullVolumeRing)
			next.ring.stopMaintenance(true) // it is done at the end
			if got := len(segmentFiles(t, dir)); got != left-2 {
				t.Errorf("%d of %d segments are left at the start, want two fewer", got, left)
			}
			writeKilobytes(t, next, 1000, 100)
			removeOne() // the index is written to a new file
			if err := next.Stop(); err != nil {
				t.Fatal(err)
			}
			wantPackets(t, dir, 1000, 100)
		})
	}
}

// A crash can leave a segment without anything in it. That one gives no room, so
// the next goes with it: for packets, for the files of a start and for the index.
func TestFullVolumeWithAnEmptySegment(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for _, use := range []string{"packets", "files", "the index"} {
		t.Run("for "+use, func(t *testing.T) {
			dir := volume(t, 1<<20)
			crashed := startRing(t, dir, fullVolumeRing)
			crashed.ring.stopMaintenance(true) // it is done here instead
			writeKilobytes(t, crashed, 0, 300)
			maintain(t, crashed) // the index says which segment is the oldest
			kill(t, crashed)
			segments := segmentFiles(t, dir)
			if err := os.Truncate(segments[0], 0); err != nil {
				t.Fatal(err)
			}
			take(t, dir, 0) // the file of others exists before there is no room for one
			if use == "files" {
				useUpFiles(t, dir)
			}
			next := startRing(t, dir, fullVolumeRing)
			next.ring.stopMaintenance(true) // it is done here instead
			want := 50
			if use == "the index" {
				want += 10
				writeKilobytes(t, next, 1050, 10)
				fill(t, dir)
				maintain(t, next)
			}
			fill(t, dir)
			writeKilobytes(t, next, 1000, 50)
			if n, _ := next.GetStats(); n != want {
				t.Errorf("%d packets are written, want all %d", n, want)
			}
			if _, err := os.Stat(segments[0]); !os.IsNotExist(err) {
				t.Errorf("the empty segment is still there: %v", err)
			}
			_ = next.Stop() // the index can fail to find room
		})
	}
}

// Runs at the same time take in the same earlier segments. One that another run
// has deleted gives no room for the index.
func TestFullVolumeWhereAnotherRunHasDeleted(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	dir := volume(t, 1<<20)
	earlier := startRing(t, dir, fullVolumeRing)
	writeKilobytes(t, earlier, 0, 300)
	if err := earlier.Stop(); err != nil {
		t.Fatal(err)
	}
	another, pc := startRing(t, dir, fullVolumeRing), startRing(t, dir, fullVolumeRing)
	for _, c := range []*PacketCapture{another, pc} {
		c.ring.stopMaintenance(true) // it is done here instead
	}
	writeKilobytes(t, pc, 1000, 200)
	another.ring.evict(0)
	useUpFiles(t, dir)
	if err := pc.Stop(); err != nil {
		t.Errorf("stopping: %v", err)
	}
	if !mustIndex(t, pc).Closed {
		t.Error("the index does not say that the capture has ended")
	}
	if err := another.Stop(); err != nil {
		t.Fatal(err)
	}
}

// At the end the oldest segment goes for the last index. Without any but the
// newest a capture says that it could not write it. The next one finds all the
// same that it has ended, and which segments it pinned.
func TestFullVolumeAtTheStop(t *testing.T) {
	if !inOwnMounts(t) {
		return
	}
	for _, tt := range []struct {
		packets int
		left    []int // the segments
		err     error
	}{
		{300, []int{1, 3, 4, 5}, nil},
		{50, []int{1}, syscall.ENOSPC},
	} {
		t.Run(fmt.Sprintf("%d packets", tt.packets), func(t *testing.T) {
			dir := volume(t, 1<<20)
			pc := startRing(t, dir, fullVolumeRing)
			pc.Pin(testEpoch, testEpoch, PinLoss, "", "")
			writeKilobytes(t, pc, 0, tt.packets)
			pc.ring.stopMaintenance(true)
			maintain(t, pc)
			empty := fill(t, dir)
			if err := pc.Stop(); !errors.Is(err, tt.err) {
				t.Errorf("stopping on a full volume: %v, want %v", err, tt.err)
			}
			var left []int
			for _, s := range mustIndex(t, pc).Segments {
				if _, err := os.Stat(filepath.Join(dir, s.File)); err == nil {
					left = append(left, s.Seq)
				}
			}
			if closed := mustIndex(t, pc).Closed; !slices.Equal(left, tt.left) || closed != (tt.err == nil) {
				t.Errorf("segments %v are left and the index says closed %v, want %v", left, closed, tt.left)
			}
			empty()

			next := startRing(t, dir, RotationConfig{SegmentBytes: 64 << 10, BudgetBytes: 192 << 10})
			writeKilobytes(t, next, 1000, 200)
			if err := next.Stop(); err != nil {
				t.Fatal(err)
			}
			idx := mustIndex(t, pc)
			if segs := idx.Segments; len(segs) != 1 || segs[0].Seq != 1 || segs[0].Pinned != "loss" {
				t.Errorf("the next run has room for one segment of this one, and has %+v; want the pinned one", segs)
			}
			if !idx.Closed {
				t.Error("the next run takes this one for a running one")
			}
		})
	}
}
