package analyze_test

import (
	"reflect"
	"testing"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

func TestSeqArithmetic(t *testing.T) {
	for _, tc := range []struct {
		a, b uint32
		less bool
		diff int32
	}{
		{1, 2, true, -1},
		{2, 1, false, 1},
		{0xfffffff0, 0x10, true, -0x20},
		{0x10, 0xfffffff0, false, 0x20},
		{5, 5, false, 0},
	} {
		if got := analyze.SeqLess(tc.a, tc.b); got != tc.less {
			t.Errorf("SeqLess(%#x, %#x) = %v", tc.a, tc.b, got)
		}
		if got := analyze.SeqDiff(tc.a, tc.b); got != tc.diff {
			t.Errorf("SeqDiff(%#x, %#x) = %d, want %d", tc.a, tc.b, got, tc.diff)
		}
	}
}

// A flow whose ISN is just below the wrap keeps increasing across 0, and
// an old retransmission from before the wrap lands below without moving
// the reference.
func TestSeqUnwrapAcrossWrap(t *testing.T) {
	var u analyze.SeqUnwrapper
	if u.Anchored() {
		t.Fatal("anchored before use")
	}
	isn := uint32(0xfffff000)
	base := u.Unwrap(isn)
	if base != 1<<32|uint64(isn) || !u.Anchored() {
		t.Fatalf("first value %#x", base)
	}
	for _, tc := range []struct {
		seq  uint32
		want uint64
	}{
		{isn + 0x800, base + 0x800},
		{0x200, base + 0x1200},
		{isn + 0x100, base + 0x100},
		{0x400, base + 0x1400},
		{isn - 0x10, base - 0x10},
	} {
		if got := u.Unwrap(tc.seq); got != tc.want {
			t.Errorf("Unwrap(%#x) = %#x, want %#x", tc.seq, got, tc.want)
		}
	}

	if got := u.Near(0x400 + 0x70000000); got != base+0x1400+0x70000000 {
		t.Errorf("Near far ahead = %#x", got)
	}
	if got := u.Unwrap(0x500); got != base+0x1500 {
		t.Errorf("Unwrap after Near = %#x, want %#x", got, base+0x1500)
	}
}

func TestRangeSet(t *testing.T) {
	s := analyze.NewRangeSet(8)
	steps := []struct {
		start, end uint64
		added      uint64
		ranges     []analyze.Range
	}{
		{100, 200, 100, []analyze.Range{{100, 200}}},
		{300, 400, 100, []analyze.Range{{100, 200}, {300, 400}}},
		{150, 250, 50, []analyze.Range{{100, 250}, {300, 400}}},
		{250, 300, 50, []analyze.Range{{100, 400}}},
		{120, 180, 0, []analyze.Range{{100, 400}}},
		{50, 60, 10, []analyze.Range{{50, 60}, {100, 400}}},
		{40, 500, 460 - 310, []analyze.Range{{40, 500}}},
	}
	for i, st := range steps {
		got := s.Add(st.start, st.end)
		if got != st.added || !reflect.DeepEqual(s.Ranges(), st.ranges) {
			t.Fatalf("step %d Add(%d, %d) = %d, ranges %v; want %d, %v", i, st.start, st.end, got, s.Ranges(), st.added, st.ranges)
		}
	}

	g := analyze.NewRangeSet(8)
	g.Add(100, 200)
	g.Add(300, 400)
	g.Add(600, 700)
	if got := g.Covered(150, 650); got != 50+100+50 {
		t.Errorf("Covered = %d", got)
	}
	if got := g.Gaps(0, 800); !reflect.DeepEqual(got, []analyze.Range{{0, 100}, {200, 300}, {400, 600}, {700, 800}}) {
		t.Errorf("Gaps = %v", got)
	}
	if got := g.Gaps(150, 350); !reflect.DeepEqual(got, []analyze.Range{{200, 300}}) {
		t.Errorf("Gaps(150, 350) = %v", got)
	}
	g.TrimBelow(350)
	if got := g.Ranges(); !reflect.DeepEqual(got, []analyze.Range{{350, 400}, {600, 700}}) {
		t.Errorf("TrimBelow: %v", got)
	}
	if g.Lossy() {
		t.Error("lossy without merging")
	}

	b := analyze.NewRangeSet(3)
	b.Add(0, 10)
	b.Add(20, 30)
	b.Add(100, 110)
	b.Add(32, 40)
	if got := b.Ranges(); !reflect.DeepEqual(got, []analyze.Range{{0, 10}, {20, 40}, {100, 110}}) || !b.Lossy() {
		t.Errorf("bounded set: %v, lossy %v", got, b.Lossy())
	}
}
