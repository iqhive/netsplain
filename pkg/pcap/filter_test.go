package pcap

import (
	"testing"
)

func TestGenerateAutoFilterTCPOnly(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterUDPOnly(t *testing.T) {
	result := GenerateAutoFilter(0, 5002, 0, "", []string{"udp"})
	expected := "udp port 5002"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterQUICOnly(t *testing.T) {
	result := GenerateAutoFilter(0, 0, 5003, "", []string{"quic"})
	expected := "udp port 5003"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterTCPAndUDP(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 0, "", []string{"tcp", "udp"})
	expected := "tcp port 5001 or udp port 5002"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterAllProtocols(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 5003, "", []string{"tcp", "udp", "quic"})
	expected := "tcp port 5001 or udp port 5002 or udp port 5003"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterWithServerAddress(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "192.168.1.1", []string{"tcp"})
	expected := "(tcp port 5001) and (host 192.168.1.1)"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterWithServerAddressMultipleProtocols(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 0, "10.0.0.1", []string{"tcp", "udp"})
	expected := "(tcp port 5001 or udp port 5002) and (host 10.0.0.1)"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterNoEnabledTests(t *testing.T) {
	result := GenerateAutoFilter(0, 0, 0, "", []string{})
	expected := "tcp or udp"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterTCPFastOpen(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "", []string{"tcp_fastopen"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterTLSFastOpen(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "", []string{"tls_fastopen"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterMixedTCPVariants(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 0, "", []string{"tcp", "tcp_fastopen", "tls_fastopen", "udp"})
	expected := "tcp port 5001 or udp port 5002"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterIPv6Address(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "2001:db8::1", []string{"tcp"})
	expected := "(tcp port 5001) and (host 2001:db8::1)"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterInvalidAddress(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "invalid-address", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterZeroPorts(t *testing.T) {
	result := GenerateAutoFilter(0, 0, 0, "", []string{"tcp", "udp", "quic"})
	expected := "tcp or udp"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

// Bind-all server addresses must not become host 0.0.0.0 or host :: filter
// clauses, which match no traffic.
func TestGenerateAutoFilterUnspecifiedIPv4(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 0, "0.0.0.0", []string{"tcp", "udp"})
	expected := "tcp port 5001 or udp port 5002"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterUnspecifiedIPv6(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "::", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterUnspecifiedNoEnabledTests(t *testing.T) {
	result := GenerateAutoFilter(0, 0, 0, "0.0.0.0", nil)
	expected := "tcp or udp"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

// The IPv4-mapped form of the unspecified address is unspecified too.
func TestGenerateAutoFilterUnspecifiedMappedIPv4(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "::ffff:0.0.0.0", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

// GenerateCaptureFilter handles per-protocol ports, including TLS,
// bufferbloat, QoS and MTU. GenerateAutoFilter delegates to it.
func TestGenerateCaptureFilter(t *testing.T) {
	ports := FilterOptions{TCPPort: 5201, TLSPort: 5443, UDPPort: 5202, QUICPort: 6121}
	with := func(addr string, tests ...string) FilterOptions {
		o := ports
		o.ServerAddr = addr
		o.EnabledTests = tests
		return o
	}

	cases := []struct {
		name string
		opts FilterOptions
		want string
	}{
		{name: "tcp", opts: with("", "tcp"), want: "tcp port 5201"},
		{name: "tcp_fastopen", opts: with("", "tcp_fastopen"), want: "tcp port 5201"},
		{name: "tls_fastopen uses the TLS port", opts: with("", "tls_fastopen"), want: "tcp port 5443"},
		{name: "udp", opts: with("", "udp"), want: "udp port 5202"},
		{name: "qos runs over the UDP port", opts: with("", "qos"), want: "udp port 5202"},
		{name: "mtu runs over the UDP port", opts: with("", "mtu"), want: "udp port 5202"},
		{name: "quic", opts: with("", "quic"), want: "udp port 6121"},
		{name: "bufferbloat covers every port", opts: with("", "bufferbloat"), want: "tcp port 5201 or tcp port 5443 or udp port 5202 or udp port 6121"},

		{name: "tls variant with TLS port", opts: with("", "tls"), want: "tcp port 5443"},
		{name: "tcp and tls_fastopen both ports", opts: with("", "tcp", "tls_fastopen"), want: "tcp port 5201 or tcp port 5443"},
		{
			name: "tls_fastopen falls back to the TCP port without a TLS port",
			opts: FilterOptions{TCPPort: 5201, EnabledTests: []string{"tls_fastopen"}},
			want: "tcp port 5201",
		},
		{
			name: "tls_fastopen with neither port",
			opts: FilterOptions{UDPPort: 5202, EnabledTests: []string{"tls_fastopen"}},
			want: "tcp or udp",
		},

		{name: "repeated tests emit one clause", opts: with("", "tcp", "tcp_fastopen", "tcp"), want: "tcp port 5201"},
		{
			name: "TLS on the TCP port emits one clause",
			opts: FilterOptions{TCPPort: 5201, TLSPort: 5201, EnabledTests: []string{"tcp", "tls_fastopen"}},
			want: "tcp port 5201",
		},
		{
			name: "QUIC on the UDP port emits one clause",
			opts: FilterOptions{UDPPort: 5202, QUICPort: 5202, EnabledTests: []string{"udp", "quic"}},
			want: "udp port 5202",
		},
		{name: "stable order regardless of input order", opts: with("", "quic", "udp", "tls_fastopen", "tcp"), want: "tcp port 5201 or tcp port 5443 or udp port 5202 or udp port 6121"},

		{name: "IPv4 host", opts: with("192.0.2.1", "tcp"), want: "(tcp port 5201) and (host 192.0.2.1)"},
		{name: "IPv4 host with port", opts: with("192.0.2.1:5201", "tcp"), want: "(tcp port 5201) and (host 192.0.2.1)"},
		{name: "IPv6 host", opts: with("2001:db8::1", "tcp"), want: "(tcp port 5201) and (host 2001:db8::1)"},
		{name: "bracketed IPv6 host", opts: with("[2001:db8::1]", "tcp"), want: "(tcp port 5201) and (host 2001:db8::1)"},
		{name: "bracketed IPv6 host with port", opts: with("[2001:db8::1]:5201", "udp"), want: "(udp port 5202) and (host 2001:db8::1)"},
		{name: "unspecified IPv4 adds no host clause", opts: with("0.0.0.0", "tcp", "udp"), want: "tcp port 5201 or udp port 5202"},
		{name: "unspecified IPv6 adds no host clause", opts: with("::", "tcp"), want: "tcp port 5201"},
		{name: "bracketed unspecified IPv6 adds no host clause", opts: with("[::]:5201", "tcp"), want: "tcp port 5201"},
		{name: "mapped unspecified adds no host clause", opts: with("::ffff:0.0.0.0", "tcp"), want: "tcp port 5201"},
		{name: "hostname adds no host clause", opts: with("server.example", "tcp"), want: "tcp port 5201"},
		{name: "host only", opts: with("192.0.2.1"), want: "host 192.0.2.1"},

		{name: "mp_quic uses the MP-QUIC port", opts: FilterOptions{UDPPort: 5201, MPQUICPort: 5203, EnabledTests: []string{"mp_quic"}}, want: "udp port 5203"},
		{name: "mp_quic without a port", opts: with("", "mp_quic"), want: "tcp or udp"},
		{
			name: "mp_quic after quic",
			opts: FilterOptions{QUICPort: 5202, MPQUICPort: 5203, ServerAddr: "192.0.2.1", EnabledTests: []string{"mp_quic", "quic"}},
			want: "(udp port 5202 or udp port 5203) and (host 192.0.2.1)",
		},
		{
			name: "dns has its own host and is ORed on",
			opts: FilterOptions{TCPPort: 5201, DNSPort: 53, DNSServerAddr: "8.8.8.8", ServerAddr: "192.0.2.1", EnabledTests: []string{"tcp", "dns"}},
			want: "((tcp port 5201) and (host 192.0.2.1)) or (port 53 and host 8.8.8.8)",
		},
		{
			name: "dns to a hostname has no host clause",
			opts: FilterOptions{UDPPort: 5201, DNSPort: 5353, DNSServerAddr: "dns.example", EnabledTests: []string{"udp", "dns"}},
			want: "(udp port 5201) or (port 5353)",
		},
		{name: "dns only", opts: FilterOptions{DNSPort: 53, DNSServerAddr: "[2001:db8::53]", EnabledTests: []string{"dns"}}, want: "port 53 and host 2001:db8::53"},

		{name: "no tests", opts: with(""), want: "tcp or udp"},
		{name: "unknown tests", opts: with("", "dns", "http"), want: "tcp or udp"},
		{name: "zero ports", opts: FilterOptions{EnabledTests: []string{"tcp", "udp", "quic", "bufferbloat"}}, want: "tcp or udp"},
		{name: "unspecified address and no tests", opts: with("0.0.0.0"), want: "tcp or udp"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := GenerateCaptureFilter(tc.opts); got != tc.want {
				t.Errorf("GenerateCaptureFilter(%+v) = %q, want %q", tc.opts, got, tc.want)
			}
		})
	}
}

// GenerateAutoFilter must stay a thin wrapper: the same inputs give the same
// filter as GenerateCaptureFilter without a TLS port.
func TestGenerateAutoFilterDelegatesToGenerateCaptureFilter(t *testing.T) {
	cases := []struct {
		tcp, udp, quic int
		addr           string
		tests          []string
	}{
		{5201, 5202, 6121, "", []string{"tcp", "udp", "quic"}},
		{5201, 5202, 6121, "203.0.113.1", []string{"tcp", "tcp_fastopen", "tls_fastopen", "udp"}},
		{5201, 5202, 6121, "[2001:db8::1]", []string{"bufferbloat"}},
		{0, 0, 0, "0.0.0.0", nil},
	}
	for _, tc := range cases {
		got := GenerateAutoFilter(tc.tcp, tc.udp, tc.quic, tc.addr, tc.tests)
		want := GenerateCaptureFilter(FilterOptions{TCPPort: tc.tcp, UDPPort: tc.udp, QUICPort: tc.quic, ServerAddr: tc.addr, EnabledTests: tc.tests})
		if got != want {
			t.Errorf("GenerateAutoFilter(%d, %d, %d, %q, %v) = %q, want %q", tc.tcp, tc.udp, tc.quic, tc.addr, tc.tests, got, want)
		}
	}
}

// The automatic server capture covers every enabled listener, using both
// default and custom ports, including TLS and MP-QUIC.
func TestServerListenerFilter(t *testing.T) {
	cases := []struct {
		name                        string
		tcp, tls, udp, quic, mpquic int
		addr                        string
		want                        string
	}{
		{
			name: "defaults, TLS on, MP-QUIC off",
			tcp:  5201, tls: 5202, udp: 5201, quic: 5202,
			want: "tcp port 5201 or tcp port 5202 or udp port 5201 or udp port 5202",
		},
		{
			name: "defaults, TLS and MP-QUIC on",
			tcp:  5201, tls: 5202, udp: 5201, quic: 5202, mpquic: 5203, addr: "0.0.0.0",
			want: "tcp port 5201 or tcp port 5202 or udp port 5201 or udp port 5202 or udp port 5203",
		},
		{
			name: "defaults, TLS off",
			tcp:  5201, udp: 5201, quic: 5202,
			want: "tcp port 5201 or udp port 5201 or udp port 5202",
		},
		{
			name: "custom ports on a bound address",
			tcp:  6000, tls: 6443, udp: 6001, quic: 6002, mpquic: 6003, addr: "198.51.100.7",
			want: "(tcp port 6000 or tcp port 6443 or udp port 6001 or udp port 6002 or udp port 6003) and (host 198.51.100.7)",
		},
		{
			name: "shared ports are deduplicated",
			tcp:  7000, tls: 7000, udp: 7000, quic: 7001, mpquic: 7001,
			want: "tcp port 7000 or udp port 7000 or udp port 7001",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := GenerateCaptureFilter(FilterOptions{
				TCPPort: tc.tcp, TLSPort: tc.tls, UDPPort: tc.udp, QUICPort: tc.quic, MPQUICPort: tc.mpquic,
				ServerAddr: tc.addr, EnabledTests: ServerListenerTests(tc.tls, tc.mpquic),
			})
			if got != tc.want {
				t.Errorf("filter = %q, want %q", got, tc.want)
			}
		})
	}
}
