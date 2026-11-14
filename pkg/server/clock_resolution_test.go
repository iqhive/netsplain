package server

import "runtime"

// measured reports whether a latency or time-to-first-byte figure from a
// loopback test was measured. Go reads its monotonic clock on Windows from
// the kernel's interrupt time, which only advances at the timer tick (0.5
// to 15.6 ms), so a loopback round trip shorter than a tick reads as 0
// there: a real measurement, below the clock's resolution. Elsewhere a
// round trip always takes some time.
func measured(v float64) bool {
	if runtime.GOOS == "windows" {
		return v >= 0
	}
	return v > 0
}
