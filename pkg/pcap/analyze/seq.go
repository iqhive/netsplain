package analyze

import "sort"

// SeqLess reports whether TCP sequence number a comes before b (RFC 1982
// serial number arithmetic).
func SeqLess(a, b uint32) bool { return int32(a-b) < 0 }

// SeqDiff is a - b in sequence space, negative when a comes first.
func SeqDiff(a, b uint32) int32 { return int32(a - b) }

// SeqUnwrapper maps 32-bit sequence numbers onto a 64-bit line, so byte
// ranges can be compared across a wrap. Each value is placed within 2^31
// of the highest value returned so far; the first call is anchored at
// 1<<32, so sequence numbers before the first one seen (an old
// retransmission, a SACK below the first ACK) do not underflow. Old
// retransmissions never move the reference, only new highs do.
type SeqUnwrapper struct {
	hi       uint64
	anchored bool
}

// Unwrap returns seq's position on the 64-bit line.
func (u *SeqUnwrapper) Unwrap(seq uint32) uint64 {
	if !u.anchored {
		u.anchored = true
		u.hi = 1<<32 | uint64(seq)
		return u.hi
	}
	v := uint64(int64(u.hi) + int64(int32(seq-uint32(u.hi))))
	if v > u.hi {
		u.hi = v
	}
	return v
}

// Near places seq like Unwrap but never moves the reference, for values
// that may not belong to the sequence space at all (SACK blocks a box
// shifted, or did not shift back): one far off the line must not drag
// the data's placement with it. Before the first Unwrap it returns
// seq's position as the first call would.
func (u *SeqUnwrapper) Near(seq uint32) uint64 {
	if !u.anchored {
		return 1<<32 | uint64(seq)
	}
	return uint64(int64(u.hi) + int64(int32(seq-uint32(u.hi))))
}

// Anchored reports whether Unwrap has been called.
func (u *SeqUnwrapper) Anchored() bool { return u.anchored }

// Range is a half-open byte range [Start, End) on the unwrapped line.
type Range struct{ Start, End uint64 }

// Len is the range's size.
func (r Range) Len() uint64 { return r.End - r.Start }

// RangeSet is a set of bytes kept as sorted, disjoint, merged half-open
// ranges. It holds at most maxRanges ranges: when an Add would exceed it,
// the two ranges with the smallest gap between them are merged (the gap
// then counts as covered) and Lossy reports it, so memory stays bounded on
// a pathological flow while the totals stay close.
type RangeSet struct {
	r     []Range
	max   int
	lossy bool
}

// NewRangeSet returns an empty set holding at most maxRanges ranges (a
// minimum of 2; 0 means 4096).
func NewRangeSet(maxRanges int) *RangeSet {
	if maxRanges == 0 {
		maxRanges = 4096
	}
	return &RangeSet{max: max(maxRanges, 2)}
}

// Add adds [start, end) and returns how many of its bytes were not covered
// before.
func (s *RangeSet) Add(start, end uint64) (added uint64) {
	if end <= start {
		return 0
	}

	i := sort.Search(len(s.r), func(k int) bool { return s.r[k].End >= start })
	j := i
	newStart, newEnd := start, end
	var covered uint64
	for j < len(s.r) && s.r[j].Start <= end {
		covered += overlap(s.r[j], start, end)
		newStart = min(newStart, s.r[j].Start)
		newEnd = max(newEnd, s.r[j].End)
		j++
	}
	merged := Range{newStart, newEnd}
	switch {
	case j == i:
		s.r = append(s.r, Range{})
		copy(s.r[i+1:], s.r[i:])
		s.r[i] = merged
	default:
		s.r[i] = merged
		s.r = append(s.r[:i+1], s.r[j:]...)
	}
	if len(s.r) > s.max {
		s.mergeNearest()
	}
	return (end - start) - covered
}

// mergeNearest merges the two adjacent ranges with the smallest gap.
func (s *RangeSet) mergeNearest() {
	best := 0
	for k := 1; k < len(s.r)-1; k++ {
		if s.r[k+1].Start-s.r[k].End < s.r[best+1].Start-s.r[best].End {
			best = k
		}
	}
	s.r[best].End = s.r[best+1].End
	s.r = append(s.r[:best+1], s.r[best+2:]...)
	s.lossy = true
}

func overlap(r Range, start, end uint64) uint64 {
	lo, hi := max(r.Start, start), min(r.End, end)
	if hi <= lo {
		return 0
	}
	return hi - lo
}

// Covered returns how many bytes of [start, end) the set holds.
func (s *RangeSet) Covered(start, end uint64) uint64 {
	if end <= start {
		return 0
	}
	var n uint64
	for i := sort.Search(len(s.r), func(k int) bool { return s.r[k].End > start }); i < len(s.r) && s.r[i].Start < end; i++ {
		n += overlap(s.r[i], start, end)
	}
	return n
}

// Gaps returns the parts of [lo, hi) the set does not hold, in order.
func (s *RangeSet) Gaps(lo, hi uint64) []Range {
	var out []Range
	at := lo
	for i := sort.Search(len(s.r), func(k int) bool { return s.r[k].End > lo }); i < len(s.r) && s.r[i].Start < hi && at < hi; i++ {
		if s.r[i].Start > at {
			out = append(out, Range{at, s.r[i].Start})
		}
		at = max(at, s.r[i].End)
	}
	if at < hi {
		out = append(out, Range{at, hi})
	}
	return out
}

// TrimBelow forgets every byte below x (acknowledged data no longer worth
// tracking), keeping the set small on long flows.
func (s *RangeSet) TrimBelow(x uint64) {
	i := sort.Search(len(s.r), func(k int) bool { return s.r[k].End > x })
	s.r = append(s.r[:0], s.r[i:]...)
	if len(s.r) > 0 && s.r[0].Start < x {
		s.r[0].Start = x
	}
}

// Ranges returns a copy of the set's ranges, in order.
func (s *RangeSet) Ranges() []Range { return append([]Range(nil), s.r...) }

// Len is the number of ranges held.
func (s *RangeSet) Len() int { return len(s.r) }

// Lossy reports whether the set ever merged ranges to stay within its
// bound, so some gaps may read as covered.
func (s *RangeSet) Lossy() bool { return s.lossy }
