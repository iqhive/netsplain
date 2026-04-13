package common

import (
	"encoding/json"
	"reflect"
	"strings"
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

type oneWayConfig struct{ fakeRequestConfig }

func (oneWayConfig) RequestOneWay() bool { return true }

// The zero value of every params struct must mean bidirectional (they are
// built as bare literals throughout), params can only tighten to one-way,
// the config flag flows through ConfigToTestRequest, and the download leg
// the client asks for follows the auto-mode plateau budget.
func TestOneWayPlumbing(t *testing.T) {
	if tr := (&TestRequest{}).WithTCPParams(TCPTestParams{}); tr.OneWay {
		t.Fatal("TCPTestParams{} must be bidirectional")
	}
	if tr := (&TestRequest{}).WithUDPParams(UDPTestParams{}); tr.OneWay {
		t.Fatal("UDPTestParams{} must be bidirectional")
	}
	if tr := (&TestRequest{}).WithQUICParams(QUICTestParams{}); tr.OneWay {
		t.Fatal("QUICTestParams{} must be bidirectional")
	}
	if tr := (&TestRequest{}).WithTCPParams(TCPTestParams{OneWay: true}); !tr.OneWay {
		t.Fatal("TCPTestParams.OneWay not applied")
	}
	if tr := (&TestRequest{}).WithUDPParams(UDPTestParams{OneWay: true}); !tr.OneWay {
		t.Fatal("UDPTestParams.OneWay not applied")
	}
	if tr := (&TestRequest{}).WithQUICParams(QUICTestParams{OneWay: true}); !tr.OneWay {
		t.Fatal("QUICTestParams.OneWay not applied")
	}

	tr := ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, oneWayConfig{})
	if !tr.OneWay {
		t.Fatal("RequestOneWay() == true not copied into the request")
	}
	if tr.WithTCPParams(TCPTestParams{OneWay: false}); !tr.OneWay {
		t.Fatal("params with OneWay:false must not clear the config's --one-way")
	}
	if tr := ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, fakeRequestConfig{}); tr.OneWay {
		t.Fatal("RequestOneWay() == false must leave the request bidirectional")
	}

	cases := []struct {
		name string
		tr   TestRequest
		want int
	}{
		{"timed", TestRequest{TestMode: "timed", Duration: 10, MaxTimeToPlateauSeconds: 3, RunAfterPlateauSeconds: 2}, 10},
		{"auto with plateau budget", TestRequest{TestMode: "auto", Duration: 10, MaxTimeToPlateauSeconds: 3, RunAfterPlateauSeconds: 2}, 5},
		{"auto without max plateau", TestRequest{TestMode: "auto", Duration: 10, RunAfterPlateauSeconds: 2}, 10},
		{"auto budget beyond duration", TestRequest{TestMode: "auto", Duration: 10, MaxTimeToPlateauSeconds: 30}, 10},
	}
	for _, tc := range cases {
		if got := tc.tr.DownloadDurationSeconds(); got != tc.want {
			t.Errorf("%s: DownloadDurationSeconds() = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// The JSON contract readers rely on: "download" present means both legs
// were measured, "download_error" means the download was attempted and
// failed, neither means a one-way run; and no field anywhere combines the
// two directions.
func TestTestResultJSONShape(t *testing.T) {
	up := TestResult{Type: TCPTest, Size: LargeTest, Direction: DirectionUpload, MeanThroughput: 943}
	down := TestResult{Type: TCPTest, Size: LargeTest, Direction: DirectionDownload, MeanThroughput: 940.1}

	bidir := up
	bidir.Download = &down
	m := marshalToMap(t, bidir)
	if m["direction"] != "upload" {
		t.Fatalf("direction = %v, want upload", m["direction"])
	}
	if _, ok := m["download_error"]; ok {
		t.Fatal("download_error must be absent when the download succeeded")
	}
	nested, ok := m["download"].(map[string]interface{})
	if !ok {
		t.Fatalf("download = %v, want an object", m["download"])
	}
	if nested["direction"] != "download" || nested["mean-throughput-mbps"] != 940.1 {
		t.Fatalf("nested download = %v", nested)
	}
	if _, ok := nested["download"]; ok {
		t.Fatal("Download.Download must never be emitted")
	}
	var back TestResult
	if err := json.Unmarshal(mustJSON(t, bidir), &back); err != nil {
		t.Fatal(err)
	}
	if back.Download == nil || back.Download.Direction != DirectionDownload || back.Download.Download != nil {
		t.Fatalf("round trip lost the nested leg: %+v", back.Download)
	}

	failed := up
	failed.DownloadError = "download: no data within 25s"
	m = marshalToMap(t, failed)
	if _, ok := m["download"]; ok {
		t.Fatal("download must be absent when the leg failed")
	}
	if m["download_error"] != "download: no data within 25s" {
		t.Fatalf("download_error = %v", m["download_error"])
	}

	m = marshalToMap(t, TestResult{Type: TCPTest, Size: LargeTest})
	for _, key := range []string{"direction", "download", "download_error", "aborted"} {
		if _, ok := m[key]; ok {
			t.Fatalf("one-way / non-throughput result must not emit %q", key)
		}
	}

	rt := reflect.TypeOf(TestResult{})
	for i := 0; i < rt.NumField(); i++ {
		name := rt.Field(i).Name
		lower := strings.ToLower(name)
		if strings.Contains(lower, "combined") || strings.Contains(lower, "average") ||
			(strings.Contains(lower, "total") && strings.Contains(lower, "direction")) ||
			strings.Contains(lower, "bidir") {
			t.Fatalf("TestResult.%s looks like a combined up/down figure", name)
		}
	}
}

func TestSetAddressAndSetTypeReachTheDownloadLeg(t *testing.T) {
	r := TestResult{Type: TCPTest, Download: &TestResult{Type: TCPTest}}
	r.SetAddress("192.0.2.1")
	r.SetType(TCPFastOpenTest)
	if r.Address != "192.0.2.1" || r.Download.Address != "192.0.2.1" {
		t.Fatalf("addresses = %q / %q", r.Address, r.Download.Address)
	}
	if r.Type != TCPFastOpenTest || r.Download.Type != TCPFastOpenTest {
		t.Fatalf("types = %q / %q", r.Type, r.Download.Type)
	}
	one := TestResult{Type: UDPTest}
	one.SetAddress("::1")
	one.SetType(UDPTest)
	if one.Address != "::1" || one.Download != nil {
		t.Fatalf("one-way result after SetAddress: %+v", one)
	}
}

func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func marshalToMap(t *testing.T, v interface{}) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(mustJSON(t, v), &m); err != nil {
		t.Fatal(err)
	}
	return m
}
