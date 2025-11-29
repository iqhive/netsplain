package common

import (
	"bytes"
	"os"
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
	var buf bytes.Buffer
	stdout := os.Stdout
	rw, ww, _ := os.Pipe()
	os.Stdout = ww
	DisplayBufferbloatResults([]TestResult{r})
	_ = ww.Close()
	os.Stdout = stdout
	_, _ = buf.ReadFrom(rw)
	out := buf.String()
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
	var buf bytes.Buffer
	stdout := os.Stdout
	rw, ww, _ := os.Pipe()
	os.Stdout = ww
	DisplayBufferbloatResults([]TestResult{r})
	_ = ww.Close()
	os.Stdout = stdout
	_, _ = buf.ReadFrom(rw)
	out := buf.String()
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
