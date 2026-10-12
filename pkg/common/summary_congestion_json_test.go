package common

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A summary carrying congestion control and MP-QUIC data round-trips
// through --json / --export-results unchanged, under the documented keys;
// server_mp_quic_port appears only when the MP-QUIC test ran.
func TestSummaryCongestionAndMPQUICRoundTrip(t *testing.T) {
	bb := TestResult{
		Type:                 BufferbloatTest,
		BBCongestionUplink:   &CongestionControl{Algorithm: "cubic", Side: CCSideClient, Source: CCSourceSocket},
		BBCongestionDownlink: &CongestionControl{Side: CCSideServer, Source: CCSourceUnknown, Detail: DetailOlderServer},
	}
	mixed := bidirTCPWithCC(TCPTest,
		&CongestionControl{Algorithm: "mixed", Side: CCSideClient, Source: CCSourceSocket, Detail: "cubic 3, reno 1", Streams: map[string]int{"cubic": 3, "reno": 1}},
		&CongestionControl{Algorithm: "bbr", Side: CCSideServer, Source: CCSourceSocket})
	in := TestSummary{
		ServerAddress: "127.0.0.1", ServerTCPPort: 5201, ServerQUICPort: 5202, ServerMPQUICPort: 5203,
		Results: []TestResult{mixed, mpquicFixture(), bb},
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, key := range []string{
		`"server_mp_quic_port":5203`,
		`"congestion_control":{"algorithm":"mixed","side":"client","source":"socket","detail":"cubic 3, reno 1","streams":{"cubic":3,"reno":1}}`,
		`"congestion_control":{"algorithm":"bbr","side":"server","source":"socket"}`,
		`"mp_quic":{"negotiated":true,"scheduler":"round-robin","max_paths":4`,
		`"paths":[{"id":0,"local":"127.0.0.1:40000"`,
		`"peer_matched":true`,
		`"server_flows":[{"local":"127.0.0.1:5203"`,
		`"bb_congestion_uplink":{"algorithm":"cubic","side":"client","source":"socket"}`,
		`"bb_congestion_downlink":{"side":"server","source":"unknown","detail":"older server"}`,
	} {
		if !strings.Contains(s, key) {
			t.Errorf("JSON missing %s:\n%s", key, s)
		}
	}
	var out TestSummary
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(in.Results[1].MPQUIC, out.Results[1].MPQUIC) ||
		!reflect.DeepEqual(in.Results[1].Download.MPQUIC, out.Results[1].Download.MPQUIC) ||
		!reflect.DeepEqual(in.Results[0].CongestionControl, out.Results[0].CongestionControl) ||
		!reflect.DeepEqual(in.Results[0].Download.CongestionControl, out.Results[0].Download.CongestionControl) ||
		!reflect.DeepEqual(in.Results[2].BBCongestionDownlink, out.Results[2].BBCongestionDownlink) ||
		out.ServerMPQUICPort != 5203 {
		t.Errorf("round trip changed the data:\nin  %+v\nout %+v", in, out)
	}

	path := filepath.Join(t.TempDir(), "export.json")
	if err := ExportResultsToFile(&in, path); err != nil {
		t.Fatal(err)
	}
	exported, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(exported), `"server_mp_quic_port": 5203`) || !strings.Contains(string(exported), `"congestion_control"`) || !strings.Contains(string(exported), `"mp_quic"`) {
		t.Errorf("export lacks the new keys:\n%s", exported)
	}

	plain, err := json.Marshal(TestSummary{ServerAddress: "127.0.0.1", Results: []TestResult{bidirTCPWithCC(TCPTest, nil, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"server_mp_quic_port", "congestion_control", "mp_quic", "bb_congestion"} {
		if strings.Contains(string(plain), key) {
			t.Errorf("%s must be omitted when unset:\n%s", key, plain)
		}
	}
}
