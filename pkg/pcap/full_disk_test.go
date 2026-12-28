//go:build linux || darwin

package pcap

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// limitFileSize makes writes past size bytes of any file fail, partway
// through if they start below it, as a full disk does. The returned function
// lifts the limit.
func limitFileSize(t *testing.T, size int64) (lift func()) {
	t.Helper()
	signal.Ignore(syscall.SIGXFSZ)
	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Skipf("no file size limit here: %v", err)
	}
	limit := before
	limit.Cur = uint64(size)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Skipf("cannot limit the file size here: %v", err)
	}
	lift = func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
			t.Fatalf("lifting the file size limit: %v", err)
		}
	}
	t.Cleanup(lift)
	return lift
}

// Packets that could not be written are not in the capture, so they must not
// be in its totals or its index either, and what is written once there is
// room again must be readable.
func TestPacketsLostToAFullDiskAreNotCounted(t *testing.T) {
	pc := startRing(t, t.TempDir(), RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 1 << 30})
	pc.ring.stopMaintenance(true) // it is done here instead
	write := func(first, count int) error {
		for id := first; id < first+count; id++ {
			capture(t, pc, uint32(id), 1000, testEpoch.Add(time.Duration(id)*time.Millisecond))
		}
		_, err := pc.Sync()
		return err
	}
	check := func(when string, want ...uint32) {
		t.Helper()
		maintain(t, pc)
		sum := pc.RingSummary()
		idx := mustIndex(t, pc)
		if len(idx.Segments) != 1 {
			t.Fatalf("%s: %d segments in the index, want 1", when, len(idx.Segments))
		}
		path := pc.ring.segmentPath(1)
		if ids, _ := readPcap(t, path); !slices.Equal(ids, want) {
			t.Errorf("%s: the segment holds packets %v, want %v", when, ids, want)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		packets, bytes := pc.GetStats()
		if packets != len(want) || bytes != info.Size() {
			t.Errorf("%s: GetStats = %d packets, %d bytes; the segment holds %d, %d", when, packets, bytes, len(want), info.Size())
		}
		if sum.Packets != int64(len(want)) || sum.Bytes != info.Size() {
			t.Errorf("%s: summary says %d packets, %d bytes; the segment holds %d, %d", when, sum.Packets, sum.Bytes, len(want), info.Size())
		}
		if s := idx.Segments[0]; s.Packets != int64(len(want)) || s.Bytes != info.Size() {
			t.Errorf("%s: index says %d packets, %d bytes; the segment holds %d, %d", when, s.Packets, s.Bytes, len(want), info.Size())
		}
	}

	if err := write(0, 3); err != nil {
		t.Fatal(err)
	}
	check("before", 0, 1, 2)

	_, size := pc.GetStats()
	lift := limitFileSize(t, size+1500)
	err := write(3, 4)
	lift()
	if err == nil {
		t.Fatal("writing past the limit did not fail")
	}
	check("after the failed write", 0, 1, 2)

	if err := write(7, 2); err != nil {
		t.Fatalf("writing with room again: %v", err)
	}
	pc.ring.written = time.Time{} // a while later
	check("with room again", 0, 1, 2, 7, 8)
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}
}

// Over NFS a write can fail as a whole and leave a part of itself in the file. That
// part goes, and the next write continues at the last whole record.
func TestAFailedWriteLeavesNothingInTheFile(t *testing.T) {
	for _, flag := range []int{0, os.O_APPEND} {
		path := filepath.Join(t.TempDir(), "capture")
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var b recordBatch
		_, _ = b.Write([]byte("header "))
		if err := b.commit(f); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("header \x00\x00\x00\x00\x00\x00\x00\x00\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		lift := limitFileSize(t, b.committed)
		_, _ = b.Write([]byte("record"))
		err = b.commit(f)
		lift()
		if data, _ := os.ReadFile(path); err == nil || string(data) != "header " {
			t.Errorf("after the failed write (%v) the file has %q", err, data)
		}
		if err := b.commit(f); err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(path); string(data) != "header record" {
			t.Errorf("after the next write the file has %q", data)
		}
	}
}

// On a network drive a write can succeed although the server has no room for it.
// Only the flush brings that out, and the packets count when the server has them.
func TestARemoteFileIsWrittenOnceTheServerHasIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// The server is full at the second write, and says so again after the cut.
	replies := []error{nil, syscall.ENOSPC, syscall.ENOSPC, nil}
	b := recordBatch{flush: func(*os.File) error {
		reply := replies[0]
		replies = replies[1:]
		return reply
	}}
	for _, tt := range []struct {
		record, file string
		full         bool
	}{
		{"first ", "first ", false},
		{"second ", "first ", true},
		{"third", "first second third", false},
	} {
		_, _ = b.Write([]byte(tt.record))
		err := b.commit(f)
		data, _ := os.ReadFile(path)
		if isDiskFull(err) != tt.full || string(data) != tt.file || b.committed != int64(len(tt.file)) {
			t.Errorf("after %q: %v, the file has %q and counts %d bytes, want %q", tt.record, err, data, b.committed, tt.file)
		}
	}
	if len(replies) != 0 {
		t.Errorf("%d flushes are missing", len(replies))
	}
}

// A disk can stay full for hours. The log says when the capture begins to lose
// packets, and how many it lost once that is over or the capture ends.
func TestPacketsLostToAFullDiskAreReported(t *testing.T) {
	log := logged(t)
	dir := t.TempDir()
	pc := startRing(t, dir, RotationConfig{SegmentBytes: 1 << 20, BudgetBytes: 1 << 30})
	pc.ring.stopMaintenance(true)
	write := func(packets int, fails bool) {
		t.Helper()
		for range packets {
			// It fails when the ring buffer is full, as Sync does after it.
			_ = pc.CapturePacket(packet(1, 1000), testEpoch)
		}
		if _, err := pc.Sync(); (err != nil) != fails {
			t.Fatalf("writing %d packets: %v, want an error: %v", packets, err, fails)
		}
	}
	reported := func(when string, want ...string) {
		t.Helper()
		var got []string
		for line := range strings.Lines(log.String()) {
			if _, message, ok := strings.Cut(line, "Packet capture: "); ok {
				message, _, _ = strings.Cut(message, ":")
				got = append(got, strings.TrimSpace(message))
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the log says %q, want %q", when, got, want)
		}
	}
	const begins = "cannot write, so packets are lost"

	write(2, false)
	reported("with room")
	lift := limitFileSize(t, 1000)
	write(3, true)
	write(4, true)
	reported("on a full disk", begins)
	lift()
	write(5, false)
	reported("just after it", begins)
	pc.outage.failed = pc.outage.failed.Add(-2 * outageEnd)
	write(5, false)
	reported("a while after it", begins, "lost 7 packets while it could not write")

	// With no file to go to, packets wait for one until there is no more room
	// for them. What still waits when there is one again gets into it.
	const more = 50
	waiting := len(pc.ringBuffer)
	first := fmt.Sprintf("lost %d packets while it could not write", more-waiting)
	last := fmt.Sprintf("lost %d packets while it could not write", more)
	if err := pc.closeSegment(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".gone"); err != nil {
		t.Fatal(err)
	}
	write(more, true)
	if err := os.Rename(dir+".gone", dir); err != nil {
		t.Fatal(err)
	}
	pc.outage.failed = pc.outage.failed.Add(-2 * outageEnd)
	write(0, false)
	reported("with the directory back", begins, "lost 7 packets while it could not write", begins, first)

	if err := pc.closeSegment(); err != nil {
		t.Fatal(err)
	}
	lift = limitFileSize(t, 1)
	write(more, true)
	err := pc.Stop()
	lift()
	if err == nil {
		t.Error("stopping with packets that cannot be written did not fail")
	}
	reported("at the end", begins, "lost 7 packets while it could not write", begins, first, begins, last)
	if n, _ := pc.GetStats(); n != 12+waiting {
		t.Errorf("%d packets captured, want the %d that were written", n, 12+waiting)
	}
}
