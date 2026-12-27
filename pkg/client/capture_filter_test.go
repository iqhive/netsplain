package client

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

type mpquicPortConfig struct{ port int }

func (c mpquicPortConfig) RequestMPQUIC() common.MPQUICOptions {
	return common.MPQUICOptions{Port: c.port}
}

// The client's automatic capture filter covers every enabled test's
// server port: TLS for the TLS Fast Open test (and for the TCP tests, with
// --use-tls or for the tfo-path investigation's TLS arms), the MP-QUIC
// port and the DNS test's own server were missing.
func TestClientCaptureFilter(t *testing.T) {
	defaults := []common.TestType{
		common.MTUTest, common.QoSTest, common.DNSTest, common.TCPFastOpenTest, common.TLSFastOpenTest,
		common.UDPTest, common.QUICTest, common.HTTPTest, common.BufferbloatTest, common.MPQUICTest,
	}
	cases := []struct {
		name   string
		client *Client
		tests  []common.TestType
		want   string
	}{
		{
			name:   "default ports, default tests and MP-QUIC",
			client: NewClient("192.0.2.10", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, mpquicPortConfig{}),
			tests:  defaults,
			want:   "((tcp port 5201 or tcp port 5202 or udp port 5201 or udp port 5202 or udp port 5203) and (host 192.0.2.10)) or (port 53 and host 8.8.8.8)",
		},
		{
			name:   "custom ports",
			client: NewClient("2001:db8::10", 6000, 6443, 6001, 6002, 5353, "2001:db8::53", false, false, true, false, true, mpquicPortConfig{port: 6003}),
			tests:  defaults,
			want:   "((tcp port 6000 or tcp port 6443 or udp port 6001 or udp port 6002 or udp port 6003) and (host 2001:db8::10)) or (port 5353 and host 2001:db8::53)",
		},
		{
			name:   "TCP over TLS only",
			client: NewClient("192.0.2.10", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, true, false, false, true, nil),
			tests:  []common.TestType{common.TCPTest},
			want:   "(tcp port 5201 or tcp port 5202) and (host 192.0.2.10)",
		},
		{
			name:   "TCP without TLS still covers the TLS port",
			client: NewClient("192.0.2.10", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil),
			tests:  []common.TestType{common.TCPTest},
			want:   "(tcp port 5201 or tcp port 5202) and (host 192.0.2.10)",
		},
		{
			name:   "MP-QUIC without a config uses the default port",
			client: NewClient("192.0.2.10", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil),
			tests:  []common.TestType{common.MPQUICTest},
			want:   "(udp port 5203) and (host 192.0.2.10)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.client.captureFilter(tc.tests); got != tc.want {
				t.Errorf("captureFilter = %q\n want %q", got, tc.want)
			}
		})
	}
}

// The capture has to say whose traffic it wants, or it opens whichever
// interface is listed first.
func TestCaptureFollowsTheTestedHost(t *testing.T) {
	for _, tt := range []struct {
		name   string
		filter string
		tests  []common.TestType
		want   string
	}{
		{"netsplain server", "", []common.TestType{common.TCPTest, common.DNSTest}, "203.0.113.5"},
		{"every test", "", nil, "203.0.113.5"},
		{"DNS server only", "", []common.TestType{common.DNSTest}, "127.0.0.53"},
		{"own filter", "tcp port 5201", []common.TestType{common.TCPTest}, "203.0.113.5"},
		{"own filter for loopback", "host 127.0.0.1", []common.TestType{common.TCPTest}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := NewClient("203.0.113.5", 5201, 5203, 5201, 5202, 53, "127.0.0.53", false, false, false, false, false, pcapFilterConfig(tt.filter))
			if got := c.captureConfig("out.pcap", nil, tt.tests, 128); got.Peer != tt.want {
				t.Errorf("Peer = %q, want %q", got.Peer, tt.want)
			}
		})
	}
}

type pcapFilterConfig string

func (f pcapFilterConfig) PCAPFilter() string { return string(f) }
