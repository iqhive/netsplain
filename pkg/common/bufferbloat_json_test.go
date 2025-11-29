package common

import (
	"encoding/json"
	"testing"
)

func TestBufferbloatJSONFields(t *testing.T) {
	r := TestResult{
		Type:                      BufferbloatTest,
		BaselineUplinkLatencyMs:   10.5,
		BaselineDownlinkLatencyMs: 11.2,
		LoadedUplinkLatencyMs:     25.3,
		LoadedDownlinkLatencyMs:   30.1,
		BaselineLossPct:           1.5,
		DownlinkLoadedLossPct:     2.0,
		PacketLoss:                0.8,
		ECNECT0:                   12,
		ECNECT1:                   3,
		ECNCE:                     1,
		TCPTotalRetransmissions:   5,
		TCPFastRetransmissions:    2,
		TCPTimeoutRetransmissions: 3,
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	var r2 TestResult
	if err := json.Unmarshal(b, &r2); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if r2.ECNECT0 != 12 || r2.ECNECT1 != 3 || r2.ECNCE != 1 {
		t.Fatalf("ecn fields lost: %+v", r2)
	}
	if r2.LoadedDownlinkLatencyMs != 30.1 || r2.BaselineUplinkLatencyMs != 10.5 {
		t.Fatalf("directional latency lost: %+v", r2)
	}
}
