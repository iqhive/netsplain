package common

import "math"

// z95 is the two-sided 95% normal quantile.
const z95 = 1.959963984540054

// WilsonInterval returns the Wilson score interval for k successes in n
// trials at normal quantile z (use 1.96 for 95%). It stays inside [0, 1]
// and behaves at k = 0 and k = n, where the normal approximation reports a
// zero-width interval; (0, 1) for n <= 0.
func WilsonInterval(k, n int, z float64) (lo, hi float64) {
	if n <= 0 {
		return 0, 1
	}
	if k < 0 {
		k = 0
	}
	if k > n {
		k = n
	}
	nf := float64(n)
	p := float64(k) / nf
	z2 := z * z
	denom := 1 + z2/nf
	center := (p + z2/(2*nf)) / denom
	half := z * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf)) / denom
	lo, hi = math.Max(0, center-half), math.Min(1, center+half)

	if k == 0 {
		lo = 0
	}
	if k == n {
		hi = 1
	}
	return lo, hi
}

// NewRateEstimate builds a RateEstimate with its Wilson 95% interval.
func NewRateEstimate(arm, label string, failures, trials int) RateEstimate {
	r := RateEstimate{Arm: arm, Label: label, Failures: failures, Trials: trials}
	if trials > 0 {
		r.Rate = float64(failures) / float64(trials)
	}
	r.Lower, r.Upper = WilsonInterval(failures, trials, z95)
	return r
}

// FisherExactOneSided returns the one-sided Fisher exact p-value that group
// A fails more often than group B: P(X >= aFail) for X hypergeometric with
// the table's margins fixed. It returns 1 when either group is empty.
func FisherExactOneSided(aFail, aTrials, bFail, bTrials int) float64 {
	if aTrials <= 0 || bTrials <= 0 || aFail < 0 || bFail < 0 || aFail > aTrials || bFail > bTrials {
		return 1
	}
	n := aTrials + bTrials
	k := aFail + bFail
	maxX := k
	if aTrials < maxX {
		maxX = aTrials
	}
	denom := logChoose(n, aTrials)
	p := 0.0
	for x := aFail; x <= maxX; x++ {
		if k-x > bTrials {
			continue
		}
		p += math.Exp(logChoose(k, x) + logChoose(n-k, aTrials-x) - denom)
	}
	return math.Min(1, p)
}

// logChoose is ln C(n, k).
func logChoose(n, k int) float64 {
	if k < 0 || k > n {
		return math.Inf(-1)
	}
	a, _ := math.Lgamma(float64(n + 1))
	b, _ := math.Lgamma(float64(k + 1))
	c, _ := math.Lgamma(float64(n - k + 1))
	return a - b - c
}
