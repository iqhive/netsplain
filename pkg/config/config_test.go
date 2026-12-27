package config

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Helper to create a Config with a custom Client and ServerPort
func makeConfig(client string, serverPort int) *Config {
	return &Config{
		Client: func() string { return client },
		TCPPort: func() int {
			if serverPort == 0 {
				return 5201
			}
			return serverPort
		},
		TLSPort: func() int {
			if serverPort == 0 {
				return 5202
			}
			return serverPort
		},
		UDPPort: func() int {
			if serverPort == 0 {
				return 5201
			}
			return serverPort
		},
		QUICPort: func() int {
			if serverPort == 0 {
				return 5202
			}
			return serverPort
		},
	}
}

// Save and restore lookupIP for mocking
var origLookupIP = lookupIP

type lookupIPFunc func(host string) ([]net.IP, error)

func mockLookupIP(f lookupIPFunc) func() {
	lookupIP = f
	return func() { lookupIP = origLookupIP }
}

// A port in the server address stands for TCP and UDP, each unless its own
// flag moved it off the default. The two are looked at separately, so one
// flag that names the address's port does not leave the other at 5201.
func TestPortsFor(t *testing.T) {
	for _, tt := range []struct {
		address          string
		tcpFlag, udpFlag int
		tcp, udp         int
	}{
		{"127.0.0.1", 5201, 5201, 5201, 5201},
		{"127.0.0.1", 6000, 7000, 6000, 7000},
		{"", 5201, 5201, 5201, 5201},
		{"::1", 5201, 5201, 5201, 5201},
		{"[::1]", 5201, 5201, 5201, 5201},
		{"127.0.0.1:6000", 5201, 5201, 6000, 6000},
		{"[::1]:6000", 5201, 5201, 6000, 6000},
		{"example.com:5201", 5201, 5201, 5201, 5201},
		// One flag names the same port as the address.
		{"example.com:6000", 6000, 5201, 6000, 6000},
		{"example.com:6000", 5201, 6000, 6000, 6000},
		// A flag that names another port wins.
		{"example.com:6000", 7000, 5201, 7000, 6000},
		{"example.com:6000", 5201, 7000, 6000, 7000},
		{"example.com:6000", 7000, 8000, 7000, 8000},
		{"example.com:5201", 6000, 5201, 6000, 5201},
	} {
		cfg := &Config{TCPPort: func() int { return tt.tcpFlag }, UDPPort: func() int { return tt.udpFlag }}
		tcp, udp, err := cfg.PortsFor(tt.address)
		if err != nil || tcp != tt.tcp || udp != tt.udp {
			t.Errorf("PortsFor(%q) with --tcp-port %d --udp-port %d = %d, %d, %v; want %d, %d", tt.address, tt.tcpFlag, tt.udpFlag, tcp, udp, err, tt.tcp, tt.udp)
		}
	}
	cfg := &Config{TCPPort: func() int { return 5201 }, UDPPort: func() int { return 5201 }}
	for _, address := range []string{"127.0.0.1:abc", "example.com:65536", "example.com:-1"} {
		if tcp, udp, err := cfg.PortsFor(address); err == nil {
			t.Errorf("PortsFor(%q) = %d, %d; want an error", address, tcp, udp)
		}
	}
}

func TestGetClientAddresses_IPs(t *testing.T) {
	tests := []struct {
		name    string
		client  string
		wantH   string
		wantV4  string
		wantV6  string
		wantErr bool
	}{
		{"ipv4 address", "192.168.1.1:1234", "192.168.1.1", "192.168.1.1", "", false},
		{"ipv6 address", "[2001:db8::1]:1234", "2001:db8::1", "", "2001:db8::1", false},
		{"invalid ip", "999.999.999.999:1234", "", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := makeConfig(tt.client, 5201)
			h, v4, v6, err := cfg.GetClientAddresses()
			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if h != tt.wantH {
				t.Errorf("host = %v, want %v", h, tt.wantH)
			}
			switch {
			case tt.wantV4 == "":
				if v4.IsValid() {
					t.Errorf("ipv4 = %v, want invalid", v4)
				}

			case v4.String() != tt.wantV4:
				t.Errorf("ipv4 = %v, want %v", v4, tt.wantV4)
			}
			switch {
			case tt.wantV6 == "":
				if v6.IsValid() {
					t.Errorf("ipv6 = %v, want invalid", v6)
				}

			case v6.String() != tt.wantV6:
				t.Errorf("ipv6 = %v, want %v", v6, tt.wantV6)
			}
		})
	}
}

func TestGetClientAddresses_Hostname(t *testing.T) {
	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		if host == "testhost" {
			return []net.IP{
				net.ParseIP("10.0.0.1"),
				net.ParseIP("2001:db8::2"),
			}, nil
		}
		return nil, errors.New("not found")
	})
	defer restore()

	cfg := makeConfig("testhost:1234", 5201)
	h, v4, v6, err := cfg.GetClientAddresses()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h != "testhost" {
		t.Errorf("host = %v, want testhost", h)
	}
	if !v4.IsValid() || v4.String() != "10.0.0.1" {
		t.Errorf("ipv4 = %v, want 10.0.0.1", v4)
		t.Logf("DEBUG: v4 = %v, v6 = %v", v4, v6)
	}
	if !v6.IsValid() || (v6.String() != "2001:db8::2" && v6.String() != "::ffff:10.0.0.1") {
		t.Errorf("ipv6 = %v, want 2001:db8::2 or ::ffff:10.0.0.1", v6)
		t.Logf("DEBUG: v4 = %v, v6 = %v", v4, v6)
	}
}

func TestGetClientAddresses_HostnameNoIPs(t *testing.T) {
	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		return []net.IP{}, nil
	})
	defer restore()

	cfg := makeConfig("noips:1234", 5201)
	_, _, _, err := cfg.GetClientAddresses()
	if err == nil || !strings.Contains(err.Error(), "no IP addresses found") {
		t.Errorf("expected error for no IPs, got %v", err)
	}
}

func TestGetClientAddresses_LookupError(t *testing.T) {
	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		return nil, errors.New("lookup failed")
	})
	defer restore()

	cfg := makeConfig("failhost:1234", 5201)
	_, _, _, err := cfg.GetClientAddresses()
	if err == nil || !strings.Contains(err.Error(), "lookup failed") {
		t.Errorf("expected lookup error, got %v", err)
	}
}

// netsplain.json is optional. NewConfig must use WithDefaultFileConfig and
// initialise working accessors in a directory without that file.
func TestNewConfigWithoutConfigFile(t *testing.T) {
	tmpDir := t.TempDir()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	defer func() { _ = os.Chdir(oldWd) }()

	cfg, err := NewConfig()
	if err != nil {
		t.Fatalf("NewConfig without netsplain.json failed: %v", err)
	}
	if cfg == nil {
		t.Fatal("NewConfig returned nil config")
	}

	if got := cfg.BBProtoLoad(); got != "tcp" {
		t.Errorf("BBProtoLoad() = %q, want default %q", got, "tcp")
	}
	if got := cfg.TCPPort(); got != 5201 {
		t.Errorf("TCPPort() = %d, want default 5201", got)
	}
}

// GetAddressesFor supports the interactive UI's server configuration screen
// and must resolve an explicit address the same way
// GetClientAddresses does, for both IP literals and hostnames.
func TestGetAddressesFor(t *testing.T) {
	cfg := makeConfig("", 5201)

	host, ipv4, ipv6, err := cfg.GetAddressesFor("127.0.0.1")
	if err != nil {
		t.Fatalf("GetAddressesFor(127.0.0.1) failed: %v", err)
	}
	if host != "127.0.0.1" || !ipv4.IsValid() || ipv6.IsValid() {
		t.Errorf("unexpected result for IPv4 literal: host=%q ipv4=%v ipv6=%v", host, ipv4, ipv6)
	}

	host, ipv4, ipv6, err = cfg.GetAddressesFor("::1")
	if err != nil {
		t.Fatalf("GetAddressesFor(::1) failed: %v", err)
	}
	if host != "::1" || ipv4.IsValid() || !ipv6.IsValid() {
		t.Errorf("unexpected result for IPv6 literal: host=%q ipv4=%v ipv6=%v", host, ipv4, ipv6)
	}

	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		return []net.IP{net.IPv4(192, 0, 2, 7), net.ParseIP("2001:db8::7")}, nil
	})
	defer restore()

	host, ipv4, ipv6, err = cfg.GetAddressesFor("test.example:5201")
	if err != nil {
		t.Fatalf("GetAddressesFor(hostname) failed: %v", err)
	}
	if host != "test.example" || !ipv4.IsValid() || !ipv6.IsValid() {
		t.Errorf("unexpected result for hostname: host=%q ipv4=%v ipv6=%v", host, ipv4, ipv6)
	}

	restoreFailing := mockLookupIP(func(host string) ([]net.IP, error) {
		return nil, errors.New("no such host")
	})
	defer restoreFailing()
	_, _, _, err = cfg.GetAddressesFor("nonexistent.invalid")
	if err == nil {
		t.Error("expected error for unresolvable hostname")
	}
}

// The --analyze-pcap window and local addresses parse at startup; a bad
// value names its flag, and a peer capture needs a capture to compare.
func TestAnalyzePCAPFlags(t *testing.T) {
	from := time.Date(2025, 1, 1, 7, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		set     map[string]interface{}
		wantErr string
		from    time.Time
		to      time.Time
		local   []netip.Addr
	}{
		{name: "unset"},
		{name: "window", set: map[string]interface{}{"analyze-pcap": "x.pcap", "analyze-pcap-from": "2025-01-01T07:00:00Z", "analyze-pcap-to": "2025-01-01T09:30:00+02:00"},
			from: from, to: from.Add(30 * time.Minute)},
		{name: "open end", set: map[string]interface{}{"analyze-pcap-from": "2025-01-01T07:00:00Z"}, from: from},
		{name: "bad from", set: map[string]interface{}{"analyze-pcap-from": "yesterday"}, wantErr: "analyze-pcap-from"},
		{name: "bad to", set: map[string]interface{}{"analyze-pcap-to": "2025-01-01 07:00"}, wantErr: "analyze-pcap-to"},
		{name: "to before from", set: map[string]interface{}{"analyze-pcap-from": "2025-01-01T07:00:00Z", "analyze-pcap-to": "2025-01-01T06:00:00Z"},
			wantErr: "analyze-pcap-to must be after analyze-pcap-from"},
		{name: "local addresses", set: map[string]interface{}{"analyze-pcap-local": " 192.0.2.5, ::ffff:192.0.2.1 ,2001:db8::5"},
			local: []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::5")}},
		{name: "bad local", set: map[string]interface{}{"analyze-pcap-local": "192.0.2.5,host"}, wantErr: "analyze-pcap-local"},
		{name: "peer without capture", set: map[string]interface{}{"analyze-pcap-peer": "server.pcap"}, wantErr: "analyze-pcap-peer needs --analyze-pcap"},
		{name: "peer with capture", set: map[string]interface{}{"analyze-pcap": "client.pcap", "analyze-pcap-peer": "server.pcap"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newInitConfig(t, tc.set)
			err := cfg.Validate()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Validate = %v, want an error naming %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			gotFrom, gotTo, _ := cfg.AnalyzePCAPWindow()
			if !gotFrom.Equal(tc.from) || !gotTo.Equal(tc.to) {
				t.Errorf("window %s - %s, want %s - %s", gotFrom, gotTo, tc.from, tc.to)
			}
			local, _ := cfg.AnalyzePCAPLocalAddrs()
			if !reflect.DeepEqual(local, tc.local) {
				t.Errorf("local %v, want %v", local, tc.local)
			}
		})
	}
	if !newInitConfig(t, nil).PCAPAnalyze() {
		t.Error("--pcap-analyze must default to on")
	}
}

// --use-bpf needs privileges and can slow a download, so it is opt-in.
func TestUseBPFFlag(t *testing.T) {
	if newInitConfig(t, nil).UseBPF() {
		t.Error("--use-bpf must default to off")
	}
	if !newInitConfig(t, map[string]interface{}{"use-bpf": true}).UseBPF() {
		t.Error("--use-bpf was ignored")
	}
}

// The XDP counter turns GRO off, so it is opt-in apart from --use-bpf.
func TestUseXDPFlag(t *testing.T) {
	if newInitConfig(t, nil).UseXDP() {
		t.Error("--use-xdp must default to off")
	}
	if newInitConfig(t, map[string]interface{}{"use-bpf": true}).UseXDP() {
		t.Error("--use-bpf turned on --use-xdp")
	}
	if !newInitConfig(t, map[string]interface{}{"use-xdp": true}).UseXDP() {
		t.Error("--use-xdp was ignored")
	}
}
