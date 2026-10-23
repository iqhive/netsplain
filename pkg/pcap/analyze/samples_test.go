package analyze_test

import (
	"math"
	"testing"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Samples keeps a bounded, deterministic sample: exact count, min, max and
// mean, and quantiles close to the full series' after decimation.
func TestSamples(t *testing.T) {
	var empty analyze.Samples
	if empty.N() != 0 || empty.Quantile(0.5) != 0 || empty.Mean() != 0 {
		t.Fatal("empty samples are not zero")
	}
	s := analyze.Samples{Cap: 64}
	for i := 1; i <= 10000; i++ {
		s.Add(float64(i))
	}
	if s.N() != 10000 || s.Min() != 1 || s.Max() != 10000 || s.Mean() != 5000.5 {
		t.Fatalf("N %d min %v max %v mean %v", s.N(), s.Min(), s.Max(), s.Mean())
	}
	for _, q := range []float64{0.5, 0.9, 0.99} {
		if got, want := s.Quantile(q), q*10000; math.Abs(got-want) > 0.03*10000 {
			t.Errorf("Quantile(%v) = %v, want about %v", q, got, want)
		}
	}
	if s.Quantile(0) != 1 || s.Quantile(1) != 10000 {
		t.Error("quantiles 0 and 1 are not min and max")
	}
	again := analyze.Samples{Cap: 64}
	for i := 1; i <= 10000; i++ {
		again.Add(float64(i))
	}
	if again.Quantile(0.5) != s.Quantile(0.5) {
		t.Error("the same series gives different quantiles")
	}
}
