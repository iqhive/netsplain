package common

func WithinPercent(a, b float64, pct float64) bool {
	if pct < 0 {
		pct = 0
	}
	if a == 0 && b == 0 {
		return true
	}
	if a == 0 || b == 0 {
		return false
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return (diff / a) <= (pct / 100.0)
}

func Plateau3(samples []float64, pct float64) bool {
	if len(samples) < 3 {
		return false
	}
	last := samples[len(samples)-3:]
	mean := (last[0] + last[1] + last[2]) / 3.0
	if mean <= 0 {
		return false
	}
	for _, v := range last {
		if !WithinPercent(mean, v, pct) {
			return false
		}
	}
	return true
}
