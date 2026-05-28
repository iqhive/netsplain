// Package config loads and validates measurement settings.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/cfggo"
)

// lookupIP is a package-level variable to allow mocking in tests.
var lookupIP = net.LookupIP

// Config holds the measurement options consumed by the application.
type Config struct {
	cfggo.Structure

	ServerMode    func() bool   `cfggo:"server" default:"false" help:"Run in server mode"`
	ServerAddress func() string `cfggo:"server-address" default:"0.0.0.0" help:"Server address to bind to"`
	TCPPort       func() int    `cfggo:"tcp-port" default:"5201" help:"Client/Server port for TCP tests"`
	TLSPort       func() int    `cfggo:"tls-port" default:"5202" help:"Client/Server port for TLS over TCP tests"`
	UDPPort       func() int    `cfggo:"udp-port" default:"5201" help:"Client/Server port for UDP tests"`
	QUICPort      func() int    `cfggo:"quic-port" default:"5202" help:"Client/Server port for QUIC tests"`

	Client   func() string `cfggo:"client" default:"" help:"Run in client mode and connect to specified server address and port (e.g. --client 192.168.1.10:5201)"`
	Duration func() int    `cfggo:"duration" default:"10" help:"Test duration in seconds"`
	Parallel func() int    `cfggo:"parallel" default:"1" help:"Number of parallel connections"`

	TCPTest           func() bool `cfggo:"tcp" default:"false" help:"Run TCP tests"`
	TCPFastOpenTest   func() bool `cfggo:"tcp-fastopen" default:"false" help:"Run TCP Fast Open tests"`
	TLSFastOpenTest   func() bool `cfggo:"tls-fastopen" default:"false" help:"Run TLS with TCP Fast Open tests"`
	TCPBufferSize     func() int  `cfggo:"tcp-buffer" default:"128" help:"TCP buffer size in KB"`
	MTUHint           func() int  `cfggo:"mtu-hint" default:"0" help:"MTU hint for testing (0 = auto-detect from TCP MSS)"`
	MTU               func() int  `cfggo:"mtu" default:"0" help:"Force MTU (skip MTU discovery)"`
	FastOpenUserSpace func() bool `cfggo:"fastopen-userspace" default:"false" help:"Use userspace TCP Fast Open implementation when available"`
	TCPMSSClampDetect func() bool `cfggo:"tcp-mss-clamp-detect" default:"false" help:"Detect TCP MSS clamping by walking TTL hops"`

	UDPTest          func() bool   `cfggo:"udp" default:"false" help:"Run UDP tests"`
	UDPPacketSize    func() int    `cfggo:"udp-packet" default:"1400" help:"UDP packet size in bytes"`
	UDPBandwidth     func() int    `cfggo:"udp-bandwidth" default:"1000" help:"UDP target bandwidth in Mbps"`
	BufferbloatTest  func() bool   `cfggo:"bufferbloat" default:"false" help:"Run Bufferbloat test"`
	BBDuration       func() int    `cfggo:"bb-duration" default:"10" help:"Bufferbloat test duration in seconds"`
	BBProbeHz        func() int    `cfggo:"bb-probe-hz" default:"5" help:"Baseline/loaded probe rate in Hz"`
	BBLoadBandwidth  func() int    `cfggo:"bb-bandwidth" default:"100" help:"Bufferbloat load bandwidth in Mbps (UDP)"`
	BBLoadPacketSize func() int    `cfggo:"bb-packet" default:"1200" help:"Bufferbloat load packet size in bytes"`
	BBProtoTest      func() string `cfggo:"bb-proto-test" default:"tcp" help:"Bufferbloat test protocol: tcp|udp|quic"`
	BBProtoLoad      func() string `cfggo:"bb-proto-load" default:"tcp" help:"Bufferbloat load protocol: tcp|udp|quic"`
	BBUplink         func() bool   `cfggo:"bb-uplink" default:"true" help:"Run uplink phase"`
	BBDownlink       func() bool   `cfggo:"bb-downlink" default:"true" help:"Run downlink phase as well"`
	BBPCAP           func() bool   `cfggo:"bb-pcap" default:"true" help:"Enable PCAP ECN/TCP stats when available"`

	QUICTest func() bool `cfggo:"quic" default:"false" help:"Run QUIC protocol tests"`

	QoSTest        func() bool   `cfggo:"qos" default:"false" help:"Run QoS/DSCP validation tests"`
	QoSMode        func() string `cfggo:"qos-mode" default:"default" help:"QoS test mode: disabled, default, specific, full"`
	QoSDSCP        func() int    `cfggo:"qos-dscp" default:"0" help:"Specific DSCP value to test (0-63)"`
	QoSBandwidth   func() int    `cfggo:"qos-bandwidth" default:"100" help:"QoS test bandwidth in Mbps"`
	QoSNumDscpPkts func() int    `cfggo:"num-dscp-packets" default:"8" help:"Number of DSCP bursts; each burst contains 8 DSCP packets"`

	ExportResults func() string `cfggo:"export-results" default:"" help:"Export results to the specified JSON file"`

	MTUDiscovery func() bool `cfggo:"mtu-discovery" default:"false" help:"Run MTU discovery"`

	DNSTest       func() bool   `cfggo:"dns" default:"false" help:"Run DNS tests"`
	DNSServerIP   func() string `cfggo:"dns-server-ip" default:"8.8.8.8" help:"DNS server IP to test against"`
	DNSServerPort func() int    `cfggo:"dns-server-port" default:"53" help:"DNS server port to test against"`
	DNSQueries    func() int    `cfggo:"dns-queries" default:"10" help:"Total number of DNS queries to make"`
	DNSSerial     func() int    `cfggo:"dns-serial" default:"1" help:"Number of serial queries to send first"`
	DNSParallel   func() int    `cfggo:"dns-parallel" default:"5" help:"Number of parallel queries to send"`
	DNSRecordType func() string `cfggo:"dns-record-type" default:"A" help:"DNS record type to query (A, AAAA, CNAME, MX, TXT, NS)"`
	DNSRecordName func() string `cfggo:"dns-record-name" default:"www.google.com" help:"DNS record name to query"`

	HTTPTest        func() bool   `cfggo:"http" default:"false" help:"Run HTTP/HTTPS tests"`
	HTTPMethod      func() string `cfggo:"http-method" default:"GET" help:"HTTP method to use (GET, POST, PUT, DELETE, etc.)"`
	HTTPURL         func() string `cfggo:"http-url" default:"https://www.google.com" help:"URL to test against"`
	HTTPPayload     func() string `cfggo:"http-payload" default:"" help:"HTTP request payload"`
	HTTPPayloadFile func() string `cfggo:"http-payload-file" default:"" help:"File containing HTTP request payload"`
	HTTPQueries     func() int    `cfggo:"http-queries" default:"10" help:"Total number of HTTP requests to make"`
	HTTPSerial      func() int    `cfggo:"http-serial" default:"1" help:"Number of serial requests to send first"`
	HTTPParallel    func() int    `cfggo:"http-parallel" default:"5" help:"Number of parallel requests to send"`

	UseTLS           func() bool   `cfggo:"use-tls" default:"false" help:"Use TLS for encrypted tests"`
	TLSCertFile      func() string `cfggo:"tls-cert" default:"" help:"Path to TLS certificate file"`
	TLSKeyFile       func() string `cfggo:"tls-key" default:"" help:"Path to TLS key file"`
	TLSVerifyCert    func() bool   `cfggo:"tls-verify-cert" default:"false" help:"Verify TLS certificate (default: skip verification)"`
	TLSSessionResume func() bool   `cfggo:"tls-session-resume" default:"true" help:"Enable TLS session resumption for 0-RTT/1-RTT"`

	UseIPv6 func() bool `cfggo:"use-ipv6" default:"true" help:"Test IPv6 addresses when hostname is provided"`

	APIAddress   func() string `cfggo:"api-address" default:"0.0.0.0:5200" help:"API address to bind to"`
	APIKey       func() string `cfggo:"api-key" default:"" help:"API key for authenticating API requests. Must be set to enable the API server."`
	APIRateLimit func() int    `cfggo:"api-rate-limit" default:"100" help:"API requests per minute per client"`
	APIAuditLog  func() string `cfggo:"api-audit-log" default:"" help:"Path to API audit log file"`
	APIAdminKey  func() string `cfggo:"api-admin-key" default:"" help:"Admin API key with elevated privileges"`

	JSONOutput           func() bool   `cfggo:"json" default:"false" help:"Output results in JSON format"`
	Verbose              func() bool   `cfggo:"verbose" default:"false" help:"Verbose output"`
	CLIUI                func() bool   `cfggo:"cli-ui" default:"false" help:"Run interactive CLI user interface"`
	EnhancedDisplay      func() bool   `cfggo:"enhanced-display" default:"false" help:"Show all collected metrics including TCP retransmission stats, interval data, and detailed timing"`
	MonitoringInterval   func() int    `cfggo:"monitoring-interval" default:"1" help:"Performance monitoring interval in seconds"`
	Mode                 func() string `cfggo:"mode" default:"auto" help:"Test mode: auto|timed"`
	AutoShortTermSeconds func() int    `cfggo:"auto-short-term-seconds" default:"3" help:"Auto mode: last X seconds window - short term window"`
	AutoLongTermSeconds  func() int    `cfggo:"auto-long-term-seconds" default:"4" help:"Auto mode: average over last Y seconds - long term window"`
	AllTestSizes         func() bool   `cfggo:"all-test-sizes" default:"false" help:"Run all test sizes including small/medium for TCP/TLS tests"`

	AnalyzePCAP        func() string `cfggo:"analyze-pcap" default:"" help:"Summarize capture files and their flows as JSON"`
	PCAPExport         func() string `cfggo:"pcap" default:"" help:"Export packet capture to specified PCAP file"`
	PCAPFilter         func() string `cfggo:"pcap-filter" default:"" help:"Custom BPF filter for packet capture (auto-generated if empty)"`
	PCAPBufferSize     func() int    `cfggo:"pcap-buffer-size" default:"10000" help:"PCAP ring buffer size in packets"`
	PCAPMaxSize        func() int64  `cfggo:"pcap-max-size" default:"104857600" help:"Maximum PCAP file size in bytes (100MB default)"`
	PCAPAuto           func() bool   `cfggo:"pcap-auto" default:"true" help:"Automatically capture to a temp PCAP file when supported and no explicit path is provided"`
	MaxConcurrentTests func() int    `cfggo:"max-concurrent-tests" default:"8" help:"Maximum number of tests to run concurrently"`
	AllTests           func() bool   `cfggo:"all-tests" default:"true" help:"Run all tests by default when none specified"`
	NoParallel         func() bool   `cfggo:"no-parallel" default:"false" help:"Disable parallel execution of tests"`

	SmallPayloadSize  func() int  `cfggo:"small-payload-size" default:"0" help:"Small payload size in bytes"`
	MediumPayloadSize func() int  `cfggo:"medium-payload-size" default:"0" help:"Medium payload size in bytes"`
	LargePayloadSize  func() int  `cfggo:"large-payload-size" default:"0" help:"Large payload size in bytes"`
	UseTCPFastOpen    func() bool `cfggo:"use-tcp-fast-open" default:"true" help:"Use TCP Fast Open globally. When true, run initial detection and enable TFO for all subsequent TCP connections if working. When false, skip detection and disable TFO."`
}

func parseHostPort(s string, defaultPort int) (string, int, error) {
	if strings.HasPrefix(s, "[") {
		// A bracketed IPv6 literal can include a port after the closing bracket.
		switch i := strings.LastIndex(s, "]:"); {
		case i != -1:
			host := s[1:i]
			portStr := s[i+2:]
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return "", 0, err
			}
			return host, port, nil

		case strings.HasSuffix(s, "]"):
			return s[1 : len(s)-1], defaultPort, nil
		}
	}

	if ip := net.ParseIP(s); ip != nil {
		return s, defaultPort, nil
	}
	if i := strings.LastIndex(s, ":"); i != -1 && !strings.Contains(s[i+1:], ":") {
		host := s[:i]
		portStr := s[i+1:]
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, err
		}
		return host, port, nil
	}
	return s, defaultPort, nil
}

// GetClientAddresses resolves the configured client target and returns the host and one address per available IP family.
func (c *Config) GetClientAddresses() (string, netip.Addr, netip.Addr, error) {
	return c.getAddresses(c.Client())
}

func (c *Config) getAddresses(address string) (string, netip.Addr, netip.Addr, error) {
	host, _, err := parseHostPort(address, c.TCPPort())
	if err != nil {
		iqlog.Error("GetClientAddresses parseHostPort(%s): %v", address, err)
		return "", netip.Addr{}, netip.Addr{}, err
	}
	iqlog.Warnf("host: %s", host)
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Is4() {
			return host, ip, netip.Addr{}, nil
		}
		if ip.Is6() {
			return host, netip.Addr{}, ip, nil
		}
		return "", netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid IP address %s", host)
	}

	if net.ParseIP(host) != nil {
		iqlog.Error("GetClientAddresses ParseAddr: %v", err)
	}

	ips, err := lookupIP(host)
	if err != nil {
		iqlog.Error("GetClientAddresses lookupIP(%s): %v", host, err)
		return "", netip.Addr{}, netip.Addr{}, err
	}
	if len(ips) == 0 {
		return "", netip.Addr{}, netip.Addr{}, fmt.Errorf("no IP addresses found for hostname %s", host)
	}
	var ipv4 netip.Addr
	var ipv6 netip.Addr
	for _, ipnet := range ips {
		addr, ok := netip.AddrFromSlice(ipnet)
		if !ok {
			continue
		}
		switch {
		case addr.Is4() && !ipv4.IsValid():
			ipv4 = addr

		case addr.Is6() && !ipv6.IsValid():

			switch {
			case addr.Is4In6() && !ipv4.IsValid():
				// Keep IPv4-mapped answers with the other IPv4 candidates.
				ipv4 = addr.Unmap()

			default:
				ipv6 = addr
			}
		}
	}
	switch {
	case ipv4.IsValid() && ipv6.IsValid():
		return host, ipv4, ipv6, nil
	case ipv4.IsValid():
		return host, ipv4, netip.Addr{}, nil
	case ipv6.IsValid():
		return host, netip.Addr{}, ipv6, nil
	}
	return "", netip.Addr{}, netip.Addr{}, fmt.Errorf("no valid IP addresses found for hostname %s", host)
}

// GetClientPort returns the port in the client target, using the configured server port when the target omits it.
func (c *Config) GetClientPort() (int, error) {
	_, port, err := parseHostPort(c.Client(), c.TCPPort())
	if err != nil {
		iqlog.Error("GetClientPort parseHostPort(%s): %v", c.Client(), err)
		return 0, err
	}
	return port, nil
}

func (c *Config) Validate() error {
	switch c.BBProtoLoad() {
	case "tcp":
	case "udp":
		if c.BBLoadBandwidth() <= 0 {
			return fmt.Errorf("BufferBloat UDP load bandwidth must be greater than 0 for UDP load protocol")
		}
	case "quic":
	default:
		return fmt.Errorf("BufferBloat load protocol must be one of: tcp, udp, quic")
	}

	switch c.BBProtoTest() {
	case "tcp":
	case "udp":
	case "quic":
	default:
		return fmt.Errorf("BufferBloat test protocol must be one of: tcp, udp, quic")
	}

	return nil
}

// NewConfig loads and initializes measurement settings.
func NewConfig() (*Config, error) {
	cfg := &Config{}
	cfg.Init(cfg, cfggo.WithFileConfig("netsplain.json"), cfggo.WithAutoSave())
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// GetAddressesFor resolves the target entered in the interactive client.
func (c *Config) GetAddressesFor(address string) (string, netip.Addr, netip.Addr, error) {
	return c.getAddresses(address)
}
