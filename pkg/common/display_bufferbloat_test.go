package common

import (
	"bytes"
	"testing"
)

func TestDisplayBufferbloatShowsLoss(t *testing.T) {
	r := TestResult{
		Type:                       BufferbloatTest,
		BaselineLatencyMs:          10,
		LoadedUplinkLatencyMs:      20,
		BaselineLossPct:            1.23,
		DownlinkLoadedLossPct:      0.0,
		PacketLoss:                 4.56,
		LoadedThroughputUplinkMbps: 100,
	}
	out := captureStdoutOf(t, func() { DisplayBufferbloatResults([]TestResult{r}) })
	if !contains(out, "Packet Loss (%)") {
		t.Fatalf("expected Packet Loss row, got: %s", out)
	}
	if !contains(out, "1.23") || !contains(out, "4.56") {
		t.Fatalf("expected loss values present, got: %s", out)
	}
}
func TestDisplayBufferbloatShowsLossRowWhenZero(t *testing.T) {
	r := TestResult{
		Type:                  BufferbloatTest,
		BaselineLatencyMs:     10,
		LoadedUplinkLatencyMs: 20,
		BaselineLossPct:       0,
		DownlinkLoadedLossPct: 0,
		PacketLoss:            0,
	}
	out := captureStdoutOf(t, func() { DisplayBufferbloatResults([]TestResult{r}) })
	if !contains(out, "Packet Loss (%)") {
		t.Fatalf("expected Packet Loss row, got: %s", out)
	}
	if !contains(out, "-") {
		t.Fatalf("expected '-' placeholder for zero loss, got: %s", out)
	}
}

func contains(s, sub string) bool {
	return bytes.Contains([]byte(s), []byte(sub))
}

// An uplink load of which nothing arrived is a measurement, so its 0 is
// shown.
func TestDisplayBufferbloatShowsZeroUplinkThroughput(t *testing.T) {
	r := TestResult{Type: BufferbloatTest, BaselineLatencyMs: 10, LoadedUplinkLatencyMs: 40, BytesSent: 1 << 20, PacketLoss: 100}
	out := captureStdoutOf(t, func() { DisplayBufferbloatResults([]TestResult{r}) })
	if !contains(out, "Throughput (Mbps)") {
		t.Errorf("no throughput row for a load that was all lost:\n%s", out)
	}
}
