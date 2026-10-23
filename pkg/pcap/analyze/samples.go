package analyze

import (
	"math"
	"slices"
)

// DefaultSampleCap is how many values a Samples keeps unless told
// otherwise.
const DefaultSampleCap = 8192

// Samples is a bounded sample of a series (RTTs, delays, gaps) for
// quantiles. It keeps every stride-th value and doubles the stride, halving
// what it holds, whenever it fills up, so memory is bounded and the result
// does not depend on randomness: the same capture always gives the same
// report. N, Min, Max and Mean are exact over every value added. The zero
// value is ready to use with DefaultSampleCap.
type Samples struct {
	// Cap bounds the values kept; 0 means DefaultSampleCap. Set it before
	// the first Add.
	Cap int

	kept     []float64
	stride   int
	skip     int
	n        int
	min, max float64
	sum      float64
	sorted   bool
}

// Add records v.
func (s *Samples) Add(v float64) {
	if s.stride == 0 {
		s.stride = 1
		s.min, s.max = v, v
	}
	s.n++
	s.sum += v
	s.min, s.max = math.Min(s.min, v), math.Max(s.max, v)
	if s.skip > 0 {
		s.skip--
		return
	}
	s.skip = s.stride - 1
	limit := s.Cap
	if limit <= 0 {
		limit = DefaultSampleCap
	}
	if len(s.kept) >= limit {
		half := s.kept[:0]
		for i := 0; i < len(s.kept); i += 2 {
			half = append(half, s.kept[i])
		}
		s.kept = half
		s.stride *= 2
		s.skip = s.stride - 1
		s.sorted = false

		return
	}
	s.kept = append(s.kept, v)
	s.sorted = false
}

// N is how many values were added.
func (s *Samples) N() int { return s.n }

// Min is the smallest value added (0 when none).
func (s *Samples) Min() float64 { return s.min }

// Max is the largest value added (0 when none).
func (s *Samples) Max() float64 { return s.max }

// Mean is the mean of every value added (0 when none).
func (s *Samples) Mean() float64 {
	if s.n == 0 {
		return 0
	}
	return s.sum / float64(s.n)
}

// Quantile returns the q-quantile (0 <= q <= 1) of the kept values,
// interpolated linearly; 0 when nothing was added. Quantile 0 and 1 are
// the exact Min and Max.
func (s *Samples) Quantile(q float64) float64 {
	if s.n == 0 {
		return 0
	}
	switch {
	case q <= 0:
		return s.min
	case q >= 1:
		return s.max
	}
	if !s.sorted {
		slices.Sort(s.kept)
		s.sorted = true
	}
	if len(s.kept) == 0 {
		return s.min
	}
	pos := q * float64(len(s.kept)-1)
	lo := int(pos)
	if lo+1 >= len(s.kept) {
		return s.kept[len(s.kept)-1]
	}
	frac := pos - float64(lo)
	return s.kept[lo] + frac*(s.kept[lo+1]-s.kept[lo])
}
