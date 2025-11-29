package common

import "testing"

func TestComputeBaselineAndLoaded(t *testing.T) {
	baseline := []float64{10, 12, 8, 10}
	loaded := []float64{30, 28, 32}
	baselineMs, loadedMs, bloatMs := ComputeBaselineAndLoaded(baseline, loaded)
	if baselineMs <= 0 || loadedMs <= 0 {
		t.Fatalf("expected positive means, got baseline=%.2f loaded=%.2f", baselineMs, loadedMs)
	}
	if bloatMs <= 0 {
		t.Fatalf("expected positive bufferbloat, got %.2f", bloatMs)
	}
}

func TestSuitabilityFromMetrics(t *testing.T) {
	in := SuitabilityInput{
		LatencyMs:              40,
		JitterMs:               5,
		LossPct:                0.2,
		ThroughputDownlinkMbps: 100,
		ThroughputUplinkMbps:   100,
	}
	m := SuitabilityFromMetrics(in)
	if m["web"] != "OK" {
		t.Fatalf("expected web OK, got %v", m["web"])
	}
	if m["gaming"] != "OK" {
		t.Fatalf("expected gaming OK, got %v", m["gaming"])
	}
	in2 := SuitabilityInput{
		LatencyMs:              220,
		JitterMs:               50,
		LossPct:                3,
		ThroughputDownlinkMbps: 10,
		ThroughputUplinkMbps:   10,
	}
	m2 := SuitabilityFromMetrics(in2)
	for k, v := range m2 {
		if v != "POOR" && k != "4k" {
			t.Fatalf("expected POOR for %s, got %v", k, v)
		}
	}
}
