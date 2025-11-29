package common

import (
	"encoding/json"
	"testing"
	"time"
)

func TestTestResultJSON(t *testing.T) {
	tr := TestResult{
		Type:           TCPTest,
		Size:           SmallTest,
		Parallel:       2,
		StartTime:      time.Now(),
		EndTime:        time.Now().Add(1 * time.Second),
		Duration:       1.0,
		BytesSent:      1024,
		BytesReceived:  1024,
		MeanThroughput: 10.0,
		PacketLoss:     0.0,
		MTU:            1500,
	}
	b, err := json.Marshal(tr)
	if err != nil {
		t.Fatalf("Failed to marshal TestResult: %v", err)
	}
	var tr2 TestResult
	if err := json.Unmarshal(b, &tr2); err != nil {
		t.Fatalf("Failed to unmarshal TestResult: %v", err)
	}
	if tr2.Type != TCPTest || tr2.Size != SmallTest || tr2.MTU != 1500 {
		t.Errorf("Unexpected values after JSON roundtrip: %+v", tr2)
	}
}

func TestTestSummaryJSON(t *testing.T) {
	ts := TestSummary{
		ServerAddress:  "127.0.0.1",
		ServerTCPPort:  5201,
		ServerTLSPort:  5202,
		ServerUDPPort:  5201,
		ServerQUICPort: 5202,
		ClientAddress:  "127.0.0.2",
		StartTime:      time.Now(),
		EndTime:        time.Now().Add(1 * time.Second),
		Results:        []TestResult{{Type: UDPTest, Size: LargeTest, MTU: 1400}},
	}
	b, err := json.Marshal(ts)
	if err != nil {
		t.Fatalf("Failed to marshal TestSummary: %v", err)
	}
	var ts2 TestSummary
	if err := json.Unmarshal(b, &ts2); err != nil {
		t.Fatalf("Failed to unmarshal TestSummary: %v", err)
	}
	if ts2.ServerAddress != "127.0.0.1" || ts2.Results[0].Type != UDPTest {
		t.Errorf("Unexpected values after JSON roundtrip: %+v", ts2)
	}
}
