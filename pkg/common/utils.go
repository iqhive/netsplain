package common

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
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

// CalculatePercentile returns the nearest-rank percentile of the samples, or zero for an empty slice.
func CalculatePercentile(values []float64, percentile float64) float64 {
	if len(values) == 0 {
		return 0
	}

	sorted := make([]float64, len(values))
	copy(sorted, values)
	sort.Float64s(sorted)

	index := int(math.Ceil(percentile/100.0*float64(len(sorted)))) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}

	return sorted[index]
}

// CalculateJitter returns the absolute difference between each consecutive pair of latency samples.
func CalculateJitter(latencies []float64) []float64 {
	if len(latencies) < 2 {
		return []float64{}
	}

	jitters := make([]float64, len(latencies)-1)
	for i := 1; i < len(latencies); i++ {
		jitters[i-1] = math.Abs(latencies[i] - latencies[i-1])
	}

	return jitters
}

// CalculateJitterStatistics summarises consecutive latency differences. Fewer than two samples produce zeroes.
func CalculateJitterStatistics(latencies []float64) (min, mean, median, max, p95, p99 float64) {
	if len(latencies) < 2 {
		return 0, 0, 0, 0, 0, 0
	}

	jitters := CalculateJitter(latencies)
	min, mean, median, max = CalculateStatistics(jitters)
	p95 = CalculatePercentile(jitters, 95)
	p99 = CalculatePercentile(jitters, 99)

	return min, mean, median, max, p95, p99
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

// ExportResultsToFile writes the summary as indented JSON, creating parent directories as needed.
func ExportResultsToFile(summary *TestSummary, filename string) error {
	jsonData, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal results to JSON: %w", err)
	}

	dir := filepath.Dir(filename)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directories for export file: %w", err)
		}
	}

	return os.WriteFile(filename, jsonData, 0644)
}
