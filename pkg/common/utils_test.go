package common

import (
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
