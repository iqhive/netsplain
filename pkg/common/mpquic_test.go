package common

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParseMPQUICLocalAddrs(t *testing.T) {
	got, err := ParseMPQUICLocalAddrs(" 10.0.0.1, ::ffff:10.0.0.2 ,2001:db8::1,")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].String() != "10.0.0.1" || got[1].String() != "10.0.0.2" || got[2].String() != "2001:db8::1" {
		t.Fatalf("got %v", got)
	}
	if got, err := ParseMPQUICLocalAddrs(""); err != nil || got != nil {
		t.Fatalf("empty: %v %v", got, err)
	}
	for _, bad := range []string{"10.0.0.1,10.0.0.1", "0.0.0.0", "::", "host.example", "10.0.0.1:5203", "fe80::1%eth0"} {
		if _, err := ParseMPQUICLocalAddrs(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidateMPQUICOptions(t *testing.T) {
	ok := MPQUICOptions{LocalAddrs: []string{"10.0.0.1", "10.0.0.2", "2001:db8::1"}}
	if err := ValidateMPQUICOptions(ok, "linux"); err != nil {
		t.Fatalf("linux two v4 + one v6: %v", err)
	}
	if err := ValidateMPQUICOptions(ok, "windows"); !errors.Is(err, ErrMPQUICMultiAddrUnsupported) {
		t.Fatalf("windows with two v4 addresses: %v", err)
	}
	if err := ValidateMPQUICOptions(ok, "freebsd"); !errors.Is(err, ErrMPQUICMultiAddrUnsupported) {
		t.Fatalf("freebsd with two v4 addresses: %v", err)
	}
	v6 := MPQUICOptions{LocalAddrs: []string{"2001:db8::1", "2001:db8::2"}}
	if err := ValidateMPQUICOptions(v6, "freebsd"); err != nil {
		t.Fatalf("freebsd with two v6 addresses: %v", err)
	}
	for _, bad := range []MPQUICOptions{
		{Scheduler: "fastest"},
		{MaxPaths: MaxMPQUICMaxPaths + 1},
		{MaxPaths: -1},
		{MaxPaths: 1, LocalAddrs: []string{"10.0.0.1", "10.0.0.2"}},
		{Port: 70000},
	} {
		if err := ValidateMPQUICOptions(bad, "linux"); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	d := MPQUICOptions{}.WithDefaults(true)
	if d.Port != DefaultMPQUICPort || d.Scheduler != MPQUICSchedulerRoundRobin || d.MaxPaths != DefaultMPQUICMaxPaths {
		t.Fatalf("client defaults: %+v", d)
	}
	if s := (MPQUICOptions{}).WithDefaults(false); s.Port != 0 {
		t.Fatalf("server default port must stay 0 (ephemeral): %+v", s)
	}
}

// Optional MP-QUIC and congestion fields are omitted from JSON when absent.
func TestCongestionAndMPQUICFieldsOmitted(t *testing.T) {
	b, err := json.Marshal(TestResult{Type: QUICTest, Download: &TestResult{Type: QUICTest}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"congestion_control", "mp_quic", "bb_congestion"} {
		if strings.Contains(string(b), key) {
			t.Errorf("result JSON carries %q without data: %s", key, b)
		}
	}
	b, err = json.Marshal(TestRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "mp_quic") {
		t.Errorf("request JSON carries mp_quic without data: %s", b)
	}
	b, err = json.Marshal(ServerInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"congestion", "mp_quic_port"} {
		if strings.Contains(string(b), key) {
			t.Errorf("server info JSON carries %q without data: %s", key, b)
		}
	}
}

// Absent congestion windows are omitted from JSON; a present window
// serializes all four counters.
func TestMPQUICWindowJSON(t *testing.T) {
	keys := []string{"cwnd_bytes", "bytes_in_flight", "peak_cwnd_bytes", "peak_bytes_in_flight"}
	for _, v := range []any{MPQUICPath{}, MPQUICFlow{}} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if strings.Contains(string(b), k) {
				t.Errorf("%T JSON carries %q without data: %s", v, k, b)
			}
		}
	}
	b, err := json.Marshal(MPQUICPath{CwndBytes: 1, BytesInFlight: 2, PeakCwndBytes: 3, PeakBytesInFlight: 4})
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range keys {
		if want := fmt.Sprintf(`"%s":%d`, k, i+1); !strings.Contains(string(b), want) {
			t.Errorf("path JSON missing %s: %s", want, b)
		}
	}
}

func TestWithMPQUICParams(t *testing.T) {
	tr := (&TestRequest{}).WithMPQUICParams(QUICTestParams{Size: LargeTest, Duration: 3, OneWay: true})
	if tr.TestType != MPQUICTest || tr.Size != LargeTest || tr.Duration != 3 || !tr.OneWay {
		t.Fatalf("got %+v", tr)
	}
}
