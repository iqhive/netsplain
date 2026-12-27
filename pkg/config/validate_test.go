package config

import (
	"net"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// newInitConfig builds a fully initialised Config (all accessors bound to
// defaults) without reading a config file, then applies the given overrides.
func newInitConfig(t *testing.T, overrides map[string]interface{}) *Config {
	t.Helper()
	cfg := &Config{}
	if err := cfg.Init(cfg); err != nil {
		t.Fatalf("Init: %v", err)
	}
	for k, v := range overrides {
		if err := cfg.Set(k, v); err != nil {
			t.Fatalf("Set(%s): %v", k, err)
		}
	}
	return cfg
}

func TestValidateDefaultsPass(t *testing.T) {
	if err := newInitConfig(t, nil).Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
}

// Validate must reject values that cannot safely configure timers, MTU
// calculations, UDP headers, DSCP fields or API rate limiting.
func TestValidateRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		key  string
		val  interface{}
		want string
	}{
		{"monitoring-interval", 0, "monitoring-interval"},
		{"monitoring-interval", -1, "monitoring-interval"},
		{"duration", 0, "duration"},
		{"mtu", 40, "mtu"},
		{"mtu", 66000, "mtu"},
		{"mtu-hint", 39, "mtu-hint"},
		{"udp-packet", 8, "udp-packet"},
		{"udp-packet", 70000, "udp-packet"},
		{"qos-dscp", 64, "qos-dscp"},
		{"qos-dscp", -1, "qos-dscp"},
		{"api-rate-limit", 0, "api-rate-limit"},
		{"impair", "loss=200%", "impair"},
		{"impair", "bogus=1", "impair"},
		{"anomaly-threshold", "not-a-number", "anomaly-threshold"},
		{"anomaly-threshold", "0", "anomaly-threshold"},
		{"anomaly-threshold", "-1", "anomaly-threshold"},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			err := newInitConfig(t, map[string]interface{}{tc.key: tc.val}).Validate()
			if err == nil {
				t.Fatalf("Validate accepted %s=%v", tc.key, tc.val)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

func TestValidateAcceptsBoundaryValues(t *testing.T) {
	cfg := newInitConfig(t, map[string]interface{}{
		"monitoring-interval": 1,
		"mtu":                 68,
		"mtu-hint":            65535,
		"udp-packet":          20,
		"qos-dscp":            63,
		"api-rate-limit":      1,
	})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("boundary values must validate: %v", err)
	}
}

// Adapter methods must expose configured func-typed fields through the
// method interfaces used by common.ConfigToTestRequest.
func TestConfigImplementsRequestConfig(t *testing.T) {
	var _ common.RequestConfig = (*Config)(nil)
	var _ common.FastOpenConfig = (*Config)(nil)

	cfg := newInitConfig(t, map[string]interface{}{
		"monitoring-interval":     4,
		"mode":                    "timed",
		"auto-short-term-seconds": 6,
		"auto-long-term-seconds":  8,
		"pcap-filter":             "udp port 5201",
		"pcap-buffer-size":        321,
		"pcap-max-size":           int64(654),
		"use-tcp-fast-open":       false,
		"impair":                  "loss=0.5%,delay=50ms,jitter=10ms",
	})
	tr := common.ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, cfg)
	if tr.MonitoringInterval != 4 || tr.TestMode != "timed" || tr.AutoShortTermSeconds != 6 || tr.AutoLongTermSeconds != 8 {
		t.Fatalf("config values not mapped into the request: %+v", tr)
	}
	if tr.PCAPFilter != "udp port 5201" || tr.PCAPBufferSize != 321 || tr.PCAPMaxSize != 654 {
		t.Fatalf("pcap values not mapped into the request: %+v", tr)
	}
	if tr.ImpairSpec != "loss=0.5%,delay=50ms,jitter=10ms" {
		t.Fatalf("impair spec not mapped into the request: %+v", tr)
	}
	if cfg.RequestUseTCPFastOpen() {
		t.Fatal("RequestUseTCPFastOpen must reflect --use-tcp-fast-open=false")
	}
	if cfg.RequestOneWay() || tr.OneWay {
		t.Fatal("bidirectional must be the default when --one-way is not given")
	}
}

// --one-way parses and reaches the request; its absence means bidirectional.
func TestOneWayFlagReachesRequest(t *testing.T) {
	cfg := newInitConfig(t, map[string]interface{}{"one-way": true})
	if !cfg.OneWay() || !cfg.RequestOneWay() {
		t.Fatal("--one-way not reflected by the accessor/adapter")
	}
	tr := common.ConfigToTestRequest("h", 1, 2, 3, 4, 53, "", false, false, false, false, false, cfg)
	if !tr.OneWay {
		t.Fatal("--one-way not mapped into the request")
	}
	if tr.WithUDPParams(common.UDPTestParams{}); !tr.OneWay {
		t.Fatal("bare params must not clear --one-way")
	}
}

func TestRequestAdaptersNilSafe(t *testing.T) {
	var cfg Config
	if cfg.RequestMonitoringInterval() != 0 || cfg.RequestTestMode() != "" || cfg.RequestPCAPMaxSize() != 0 {
		t.Fatal("nil accessors must yield zero values")
	}
	if cfg.RequestImpair() != "" {
		t.Fatal("nil Impair accessor must yield an empty string")
	}
	if cfg.RequestOneWay() {
		t.Fatal("nil OneWay accessor must default to bidirectional")
	}
	if !cfg.RequestUseTCPFastOpen() {
		t.Fatal("nil UseTCPFastOpen accessor must default to enabled")
	}
	if v, err := cfg.AnomalyThresholdValue(); err != nil || v != 3.0 {
		t.Fatalf("nil AnomalyThreshold accessor: got (%v, %v), want (3.0, nil)", v, err)
	}
}

// IPv4-mapped DNS answers must be classified as IPv4, including when an
// IPv6 answer is also present.
func TestGetAddressesUnmapsIPv4MappedAnswers(t *testing.T) {
	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("::1"), net.ParseIP("127.0.0.1")}, nil
	})
	defer restore()
	cfg := newInitConfig(t, map[string]interface{}{"client": "localhost"})
	_, ipv4, ipv6, err := cfg.GetClientAddresses()
	if err != nil {
		t.Fatal(err)
	}
	if !ipv4.IsValid() || ipv4.String() != "127.0.0.1" {
		t.Fatalf("ipv4 = %v, want 127.0.0.1", ipv4)
	}
	if !ipv6.IsValid() || ipv6.String() != "::1" {
		t.Fatalf("ipv6 = %v, want ::1", ipv6)
	}
}

// Nothing reaches a threshold of NaN or infinity, so accepting one would
// turn alerting off while the server says it is on.
func TestAnomalyThresholdMustBeReachable(t *testing.T) {
	for _, v := range []string{"NaN", "nan", "Inf", "+Inf", "-Inf", "infinity", "0", "-1", "", "three"} {
		cfg := newInitConfig(t, map[string]interface{}{"anomaly-threshold": v})
		got, err := cfg.AnomalyThresholdValue()
		if v == "" {
			if err != nil || got != 3 {
				t.Errorf("empty threshold: %v, %v; want the default of 3", got, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("threshold %q accepted as %v", v, got)
		}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "anomaly-threshold") {
			t.Errorf("Validate with threshold %q: %v, want an error that names the flag", v, err)
		}
	}
	if got, err := newInitConfig(t, map[string]interface{}{"anomaly-threshold": "2.5"}).AnomalyThresholdValue(); err != nil || got != 2.5 {
		t.Errorf("threshold 2.5: %v, %v", got, err)
	}
}
