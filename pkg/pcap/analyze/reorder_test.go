package analyze

import (
	"slices"
	"testing"
	"time"

	"github.com/google/gopacket"
)

// reorderRig numbers packets by the millisecond they were stamped at.
func reorderRig() (*reorder, func(ms, size int), *[]int) {
	start := time.Unix(1_000_000, 0)
	got := &[]int{}
	r := &reorder{emit: func(_ []byte, ci gopacket.CaptureInfo, _ uint32) {
		*got = append(*got, int(ci.Timestamp.Sub(start)/time.Millisecond))
	}}
	return r, func(ms, size int) {
		r.add(make([]byte, size), gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(ms) * time.Millisecond)}, 1)
	}, got
}

func TestReorderWaitsForLatePackets(t *testing.T) {
	r, add, got := reorderRig()
	var added []int
	for ms := 0; ms < 3000; ms += 2 {
		added = append(added, ms)
		if ms%250 == 248 {
			for late := ms - 247; late < ms; late += 2 {
				added = append(added, late)
			}
		}
	}
	for _, ms := range added {
		add(ms, 100)
	}
	if len(*got) < 1500 {
		t.Errorf("only %d packets handed on after 3 seconds", len(*got))
	}
	r.flush()
	if slices.Sort(added); !slices.Equal(*got, added) {
		t.Errorf("%d of %d packets handed on, in order: %v", len(*got), len(added), slices.IsSorted(*got))
	}
}

// A clock that was set back must not hold up what follows, and packets held
// back must not take memory without a limit.
func TestReorderIsBounded(t *testing.T) {
	r, add, got := reorderRig()
	add(3_600_000, 100)
	for ms := range 10 {
		add(ms, 100)
	}
	if want := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}; !slices.Equal(*got, want) {
		t.Errorf("after the clock was set back: %v, want %v", *got, want)
	}
	r.flush()

	r, add, got = reorderRig()
	for ms := range 100 {
		add(ms, 1<<20)
		if r.bytes > maxReorderBytes {
			t.Fatalf("%d bytes held, want at most %d", r.bytes, maxReorderBytes)
		}
	}
	r.flush()
	if len(*got) != 100 || !slices.IsSorted(*got) || r.bytes != 0 {
		t.Errorf("handed on %d packets, in order %v, %d bytes left", len(*got), slices.IsSorted(*got), r.bytes)
	}
}
