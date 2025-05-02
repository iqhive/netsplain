package common

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// CalculateStatistics returns the minimum, mean, median and maximum of the samples.
func CalculateStatistics(values []float64) (min, mean, median, max float64) {
	if len(values) == 0 {
		return 0, 0, 0, 0
	}

	sorted := make([]float64, len(values))
	copy(sorted, values)
	sort.Float64s(sorted)

	min = sorted[0]
	max = sorted[len(sorted)-1]

	sum := 0.0
	for _, v := range sorted {
		sum += v
	}
	mean = sum / float64(len(sorted))

	switch {
	case len(sorted)%2 == 0:
		median = (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2

	default:
		median = sorted[len(sorted)/2]
	}

	return min, mean, median, max
}

// BytesToMbps converts the byte count over an interval in seconds to megabits per second.
func BytesToMbps(bytes int64, durationSeconds float64) float64 {
	bits := float64(bytes) * 8
	mbits := bits / 1000000
	mbps := mbits / durationSeconds
	return math.Round(mbps*100) / 100
}

// FormatDuration selects a unit from nanoseconds through minutes for display.
func FormatDuration(d time.Duration) string {
	switch {
	case d < time.Microsecond:
		return fmt.Sprintf("%.2f ns", float64(d.Nanoseconds()))

	case d < time.Millisecond:
		return fmt.Sprintf("%.2f µs", float64(d.Nanoseconds())/1000)

	case d < time.Second:
		return fmt.Sprintf("%.2f ms", float64(d.Nanoseconds())/1000000)

	case d < time.Minute:
		return fmt.Sprintf("%.2f s", d.Seconds())

	default:
		return fmt.Sprintf("%.2f m", d.Minutes())
	}
}

// FormatBytes formats a byte count in units of 1024 bytes.
func FormatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// FormatThroughput formats a rate supplied in megabits per second using decimal bit-rate units.
func FormatThroughput(mbps float64) string {
	switch {
	case mbps < 1:
		return fmt.Sprintf("%.2f Kbps", mbps*1000)

	case mbps < 1000:
		return fmt.Sprintf("%.2f Mbps", mbps)

	default:
		return fmt.Sprintf("%.2f Gbps", mbps/1000)
	}
}
