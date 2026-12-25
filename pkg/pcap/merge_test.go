//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"slices"
	"testing"
	"time"

	"github.com/google/gopacket"
)

// mergeRig is a merge whose packets are numbered by the millisecond they
// were stamped at.
type mergeRig struct {
	*frameMerger
	start time.Time
	got   []int
}

func newMergeRig() *mergeRig {
	r := &mergeRig{start: time.Now()}
	r.frameMerger = &frameMerger{record: func(f capturedFrame) {
		r.got = append(r.got, int(f.info.Timestamp.Sub(r.start)/time.Millisecond))
	}}
	return r
}

func (r *mergeRig) at(ms int) time.Time { return r.start.Add(time.Duration(ms) * time.Millisecond) }

func (r *mergeRig) frame(stamped, arrived, size int) capturedFrame {
	return capturedFrame{data: make([]byte, size), info: gopacket.CaptureInfo{Timestamp: r.at(stamped)}, arrived: r.at(arrived)}
}

func (r *mergeRig) expect(t *testing.T, when string, want ...int) {
	t.Helper()
	if !slices.Equal(r.got, want) {
		t.Errorf("%s: recorded %v, want %v", when, r.got, want)
	}
}

// One interface's packets come at once and the other's up to a read timeout
// late, in blocks. They have to be recorded in the order they were stamped.
func TestMergeOrdersInterfacesByTimestamp(t *testing.T) {
	r := newMergeRig()
	prompt, late := r.join(), r.join()
	var want []int
	for ms := range 1000 {
		want = append(want, ms)
		if ms%2 == 0 {
			r.add(prompt, r.frame(ms, ms, 100))
			continue
		}
		if ms%100 == 99 {
			for old := ms - 98; old <= ms; old += 2 {
				r.add(late, r.frame(old, ms, 100))
			}
		}
	}
	if len(r.got) < 700 {
		t.Errorf("only %d packets recorded after a second: they wait too long", len(r.got))
	}
	r.flush(r.at(1000))
	r.expect(t, "after a flush", want...)
}

// Once the clock has been set back, packets stamped before that wait behind
// all new ones, for as long as another interface is busy.
func TestMergeAfterTheClockWasSetBack(t *testing.T) {
	r := newMergeRig()
	a, b := r.join(), r.join()
	r.add(a, r.frame(5000, 0, 100))
	r.add(b, r.frame(5001, 1, 100))
	r.add(b, r.frame(5000, 1, 100)) // two cores can swap packets by a little
	r.expect(t, "before")
	r.add(a, r.frame(1000, 2, 100))
	r.expect(t, "at the first packet after", 5000, 5001, 5000)
	r.add(b, r.frame(1001, 3, 100))
	r.add(a, r.frame(1002, 4, 100))
	r.flush(r.at(1001))
	r.expect(t, "at a flush", 5000, 5001, 5000, 1000, 1001)
}

// A flush leaves the packets that came after it was called for: another
// interface can still hand over older ones.
func TestMergeFlushKeepsLaterPackets(t *testing.T) {
	r := newMergeRig()
	prompt, late := r.join(), r.join()
	r.add(prompt, r.frame(10, 10, 100))
	r.add(prompt, r.frame(30, 30, 100))
	r.flush(r.at(20))
	r.expect(t, "at the flush", 10)
	r.add(late, r.frame(25, 40, 100))
	r.leave(late)
	r.leave(prompt)
	r.expect(t, "at the end", 10, 25, 30)
}

// A quiet link's last packets are recorded without another one behind them.
func TestMergeReleasesOnAQuietLink(t *testing.T) {
	r := newMergeRig()
	a, b := r.join(), r.join()
	r.add(a, r.frame(10, 10, 100))
	r.add(b, r.frame(5, 90, 100))
	delay := int(mergeDelay / time.Millisecond)
	r.release(r.at(10 + delay))
	r.expect(t, "while an older packet still waits")
	r.release(r.at(90 + delay))
	r.expect(t, "once both have waited", 5, 10)
}

// The packets that wait are bounded: whole super-segments of a fast link
// would otherwise add up to hundreds of megabytes.
func TestMergeIsBounded(t *testing.T) {
	r := newMergeRig()
	a, _ := r.join(), r.join()
	const size = 1 << 20
	for ms := range 100 {
		r.add(a, r.frame(ms, ms, size))
		if r.bytes > maxMergeBytes {
			t.Fatalf("%d bytes wait after %d packets, want at most %d", r.bytes, ms+1, maxMergeBytes)
		}
	}
	if len(r.got) == 0 || !slices.IsSorted(r.got) {
		t.Errorf("recorded %v, want the oldest first", r.got)
	}
	r.flush(r.at(100))
	if len(r.got) != 100 || r.bytes != 0 {
		t.Errorf("%d packets recorded and %d bytes left after a flush, want 100 and 0", len(r.got), r.bytes)
	}
}

// A queue hands packets back in the order they came, also when it grows after
// its ring has gone round, and keeps no large ring once it is empty.
func TestFrameQueueKeepsOrder(t *testing.T) {
	var q frameQueue
	pushed, popped := 0, 0
	for _, step := range []struct{ push, pop int }{{40, 30}, {60, 10}, {200, 150}, {5000, 5110}, {10, 0}} {
		for range step.push {
			q.push(capturedFrame{info: gopacket.CaptureInfo{Length: pushed}})
			pushed++
		}
		for range step.pop {
			if got := q.pop().info.Length; got != popped {
				t.Fatalf("packet %d came out as number %d", got, popped)
			}
			popped++
		}
		if q.n != pushed-popped {
			t.Fatalf("%d packets wait, want %d", q.n, pushed-popped)
		}
	}
	if len(q.ring) > maxIdleRing {
		t.Errorf("the ring still has room for %d packets", len(q.ring))
	}
}

// An interface that goes away leaves nothing behind.
func TestMergeRecordsWhatAnInterfaceLeaves(t *testing.T) {
	r := newMergeRig()
	gone, stays := r.join(), r.join()
	r.add(stays, r.frame(1, 1, 100))
	r.add(gone, r.frame(2, 2, 100))
	r.add(stays, r.frame(3, 3, 100))
	r.leave(gone)
	r.expect(t, "after it left", 1, 2)
	if len(r.queues) != 1 {
		t.Errorf("%d queues left, want 1", len(r.queues))
	}
	// Its loop can still have had a packet when it was given up.
	r.add(gone, r.frame(4, 4, 100))
	r.leave(gone)
	r.leave(stays)
	r.expect(t, "at the end", 1, 2, 3)
	if r.bytes != 0 {
		t.Errorf("%d bytes still count as waiting", r.bytes)
	}
}
