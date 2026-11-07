package common

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCalculateStatistics(t *testing.T) {
	values := []float64{1, 2, 3, 4, 5}
	min, mean, median, max := CalculateStatistics(values)
	if min != 1 || max != 5 || mean != 3 || median != 3 {
		t.Errorf("Unexpected stats: min=%v mean=%v median=%v max=%v", min, mean, median, max)
	}
}

func TestBytesToMbps(t *testing.T) {
	mbps := BytesToMbps(1250000, 1)
	if mbps != 10 {
		t.Errorf("Expected 10 Mbps, got %v", mbps)
	}
}

func TestFormatDuration(t *testing.T) {
	cases := []struct {
		d      time.Duration
		expect string
	}{
		{time.Nanosecond, "1.00 ns"},
		{time.Microsecond, "1.00 µs"},
		{time.Millisecond, "1.00 ms"},
		{time.Second, "1.00 s"},
		{time.Minute, "1.00 m"},
	}
	for _, c := range cases {
		if got := FormatDuration(c.d); got != c.expect {
			t.Errorf("For %v expected %q, got %q", c.d, c.expect, got)
		}
	}
}

func TestFormatBytes(t *testing.T) {
	if got := FormatBytes(1024); got != "1.00 KB" {
		t.Errorf("Expected 1.00 KB, got %q", got)
	}
}

func TestFormatThroughput(t *testing.T) {
	if got := FormatThroughput(0.5); got != "500.00 Kbps" {
		t.Errorf("Expected 500.00 Kbps, got %q", got)
	}
	if got := FormatThroughput(10); got != "10.00 Mbps" {
		t.Errorf("Expected 10.00 Mbps, got %q", got)
	}
	if got := FormatThroughput(2000); got != "2.00 Gbps" {
		t.Errorf("Expected 2.00 Gbps, got %q", got)
	}
}

func TestCalculateJitter(t *testing.T) {
	latencies := []float64{1.0, 3.0, 2.0, 5.0, 4.0}
	expected := []float64{2.0, 1.0, 3.0, 1.0}

	jitters := CalculateJitter(latencies)

	if len(jitters) != len(expected) {
		t.Errorf("Expected %d jitter values, got %d", len(expected), len(jitters))
	}

	for i, v := range expected {
		if jitters[i] != v {
			t.Errorf("Expected jitter[%d] = %f, got %f", i, v, jitters[i])
		}
	}
}

func TestCalculateJitterStatistics(t *testing.T) {
	latencies := []float64{1.0, 3.0, 2.0, 5.0, 4.0}
	expectedMin, expectedMean, expectedMedian, expectedMax := 1.0, 1.75, 1.5, 3.0
	expectedP95, expectedP99 := 3.0, 3.0

	min, mean, median, max, p95, p99 := CalculateJitterStatistics(latencies)

	if min != expectedMin || mean != expectedMean || median != expectedMedian || max != expectedMax {
		t.Errorf("Unexpected statistics: min=%v mean=%v median=%v max=%v, expected min=%v mean=%v median=%v max=%v",
			min, mean, median, max, expectedMin, expectedMean, expectedMedian, expectedMax)
	}

	if p95 != expectedP95 || p99 != expectedP99 {
		t.Errorf("Unexpected percentiles: p95=%v p99=%v, expected p95=%v p99=%v",
			p95, p99, expectedP95, expectedP99)
	}
}

func TestCalculatePercentile(t *testing.T) {
	values := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}

	tests := []struct {
		percentile float64
		expected   float64
	}{
		{50, 5},
		{95, 10},
		{99, 10},
		{75, 8},
		{25, 3},
	}

	for _, test := range tests {
		result := CalculatePercentile(values, test.percentile)
		if result != test.expected {
			t.Errorf("CalculatePercentile(%v, %f) = %f, expected %f", values, test.percentile, result, test.expected)
		}
	}
}

func TestExportResultsToFile(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "netsplain-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp directory: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	filename := filepath.Join(tmpDir, "test-results.json")

	summary := TestSummary{
		ServerAddress:  "127.0.0.1",
		ServerTCPPort:  5201,
		ServerTLSPort:  5202,
		ServerUDPPort:  5201,
		ServerQUICPort: 5202,
		ClientAddress:  "192.168.1.10",
		StartTime:      time.Now().Add(-1 * time.Minute),
		EndTime:        time.Now(),
		Results: []TestResult{
			{Type: TCPTest, Size: SmallTest, Parallel: 1, Duration: 5.0, BytesSent: 1024000},
		},
	}

	err = ExportResultsToFile(&summary, filename)
	if err != nil {
		t.Fatalf("ExportResultsToFile failed: %v", err)
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatalf("Failed to read exported file: %v", err)
	}

	var readSummary TestSummary
	if err := json.Unmarshal(data, &readSummary); err != nil {
		t.Fatalf("Failed to unmarshal exported JSON: %v", err)
	}

	if readSummary.ServerAddress != summary.ServerAddress ||
		readSummary.ServerTCPPort != summary.ServerTCPPort ||
		readSummary.ServerUDPPort != summary.ServerUDPPort ||
		readSummary.ServerQUICPort != summary.ServerQUICPort ||
		len(readSummary.Results) != len(summary.Results) {
		t.Errorf("Exported data doesn't match the original summary")
	}
}

// BytesToMbps must return finite values for zero duration and empty
// results.
func TestBytesToMbpsZeroDuration(t *testing.T) {
	cases := []struct {
		name     string
		bytes    int64
		duration float64
		want     float64
	}{
		{"zero duration", 1000, 0, 0},
		{"negative duration", 1000, -1, 0},
		{"normal", 125000, 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BytesToMbps(tc.bytes, tc.duration)
			if got != tc.want {
				t.Errorf("BytesToMbps(%d, %v) = %v, want %v", tc.bytes, tc.duration, got, tc.want)
			}
		})
	}
}

// Exported results and newly created parent directories must have owner-only permissions.
func TestExportResultsToFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permission bits on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "sub", "results.json")

	summary := &TestSummary{ServerAddress: "127.0.0.1"}
	if err := ExportResultsToFile(summary, target); err != nil {
		t.Fatalf("ExportResultsToFile failed: %v", err)
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("exported file permissions = %o, want 600", perm)
	}

	dirInfo, err := os.Stat(filepath.Join(dir, "sub"))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0750 {
		t.Errorf("created directory permissions = %o, want 750", perm)
	}
}
