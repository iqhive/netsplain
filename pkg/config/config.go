// Package config loads and validates measurement settings.
package config

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/iqhive/cfggo"
	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
)

// lookupIP is a package-level variable to allow mocking in tests.
var lookupIP = net.LookupIP

// Config holds the measurement options consumed by the application.
type Config struct {
	cfggo.Structure

	ShowVersion   func() bool   `cfggo:"version" default:"false" help:"Print the version and exit"`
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
	TCPBufferSize     func() int  `cfggo:"tcp-buffer" default:"0" help:"TCP socket buffer size in KB (0 = kernel autotuning). A fixed size disables autotuning and caps each stream at roughly size/RTT"`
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

	// MP-QUIC (multipath QUIC) is opt-in on
	// both ends and lives on its own UDP port and ALPN, so the standard
	// QUIC test above is unaffected. Each flag can also be set in
	// netsplain.json under the same key ("mp-quic": true).
	MPQUIC           func() bool   `cfggo:"mp-quic" default:"false" help:"Enable MP-QUIC (IETF Multipath QUIC; both ends must use compatible NetSplain MP-QUIC protocols). Server: also listen for MP-QUIC tests on UDP --mp-quic-port. Client: also run the MP-QUIC throughput test (upload + download unless --one-way) in addition to the selected or default tests; the server must have been started with --mp-quic"`
	MPQUICPort       func() int    `cfggo:"mp-quic-port" default:"5203" help:"Client/Server UDP port for MP-QUIC tests; must differ from --quic-port and --udp-port"`
	MPQUICLocalAddrs func() string `cfggo:"mp-quic-local-addrs" default:"" help:"Client: comma-separated local source addresses for the MP-QUIC test, one path each, primary first (e.g. 192.168.1.10,10.0.0.5). Only addresses of the server address's family are used. Empty: one path from the routing table's source address. Windows supports one address, FreeBSD one IPv4 address"`
	MPQUICScheduler  func() string `cfggo:"mp-quic-scheduler" default:"round-robin" help:"MP-QUIC path scheduler: round-robin (alternate packets across paths; aggregates similar paths), min-rtt (prefer the lowest-RTT path) or low-latency (lowest RTT only; never tries a second path, so effectively single-path)"`
	MPQUICMaxPaths   func() int    `cfggo:"mp-quic-max-paths" default:"4" help:"MP-QUIC: maximum paths per connection (1-16), the handshake's path included. Server: how many paths one client connection may use. Client: at least the number of --mp-quic-local-addrs"`
	// QUICBufferSize func() int  `cfggo:"quic_buffer" default:"128" help:"TCP buffer size in KB"`
	OneWay func() bool `cfggo:"one-way" default:"false" help:"Run TCP/UDP/QUIC throughput tests upload-only (client to server). By default each test also measures the download direction, server to client, on the same connection right after the upload; total wall time is then about twice --duration per test."`

	QoSTest        func() bool   `cfggo:"qos" default:"false" help:"Run QoS/DSCP validation tests"`
	QoSMode        func() string `cfggo:"qos-mode" default:"default" help:"QoS test mode: disabled, default, specific, full"`
	QoSDSCP        func() int    `cfggo:"qos-dscp" default:"0" help:"Specific DSCP value to test (0-63)"`
	QoSAllDSCP     func() bool   `cfggo:"qos-all-dscp" default:"false" help:"QoS test: send all 64 DSCP values (0-63) instead of the standard PHB set (21 values)"`
	QoSBandwidth   func() int    `cfggo:"qos-bandwidth" default:"100" help:"QoS test bandwidth in Mbps"`
	QoSNumDscpPkts func() int    `cfggo:"num-dscp-packets" default:"8" help:"Number of DSCP bursts; each burst contains one packet per tested DSCP value"`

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

	UseTLS           func() bool   `cfggo:"use-tls" default:"false" help:"Client: run the TCP test over TLS (to --tls-port), with TCP Fast Open like the plain TCP test. Server: require the TLS listener, so start fails if it cannot be opened (the listener itself is on by default, see --tls-listener)"`
	TLSListener      func() bool   `cfggo:"tls-listener" default:"true" help:"Server: also listen for TLS-over-TCP tests on --tls-port, with TCP Fast Open enabled like the TCP port and a self-signed certificate unless --tls-cert/--tls-key are given. If the port or certificate fails the server warns and runs without TLS, unless --use-tls is set"`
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
	Store        func() string `cfggo:"store" default:"" help:"Path to a CSV file for scheduled test results (enables /api/schedule/*); job definitions persist alongside it at <path>.jobs.json"`
	AnomalyAlert func() bool   `cfggo:"anomaly-alert" default:"false" help:"Alert via webhook when a scheduled job's result deviates from its learned baseline (see --alert-webhook, --anomaly-threshold)"`
	AlertWebhook func() string `cfggo:"alert-webhook" default:"" help:"Default webhook URL to POST a JSON alert to when a scheduled job's result is anomalous; a job may override it with its own alert_webhook"`
	// A string, not a float64, so a malformed value fails with a clear
	// "anomaly-threshold: ..." error from Validate() below rather than
	// cfggo's own less specific parse error.
	AnomalyThreshold func() string `cfggo:"anomaly-threshold" default:"3.0" help:"Standard deviations from a scheduled job's learned baseline that count as anomalous; a job may override it with its own anomaly_threshold"`

	JSONOutput              func() bool   `cfggo:"json" default:"false" help:"Output results in JSON format"`
	Verbose                 func() bool   `cfggo:"verbose" default:"false" help:"Verbose output"`
	LogLevel                func() string `cfggo:"log-level" default:"" help:"Log level: debug|info|warn|error (empty = info, or debug when --verbose)"`
	LogFormat               func() string `cfggo:"log-format" default:"console" help:"Log format: console|json"`
	CLIUI                   func() bool   `cfggo:"cli-ui" default:"false" help:"Run interactive CLI user interface"`
	EnhancedDisplay         func() bool   `cfggo:"enhanced-display" default:"false" help:"Show all collected metrics including TCP retransmission stats, interval data, and detailed timing"`
	MonitoringInterval      func() int    `cfggo:"monitoring-interval" default:"1" help:"Performance monitoring interval in seconds"`
	Mode                    func() string `cfggo:"mode" default:"auto" help:"Test mode: auto|timed"`
	AutoShortTermSeconds    func() int    `cfggo:"auto-short-term-seconds" default:"3" help:"Auto mode: last X seconds window - short term window"`
	AutoLongTermSeconds     func() int    `cfggo:"auto-long-term-seconds" default:"4" help:"Auto mode: average over last Y seconds - long term window"`
	MinAutoRunSeconds       func() int    `cfggo:"min-auto-run-seconds" default:"0" help:"Auto mode: never converge (stop) before this many seconds have elapsed, even if throughput has already stabilised (0 = no minimum)"`
	MaxTimeToPlateauSeconds func() int    `cfggo:"max-time-to-plateau-seconds" default:"0" help:"Auto mode: force convergence at this many seconds even if throughput has not stabilised, so a link that never settles still ends (0 = disabled, wait for real convergence)"`
	RunAfterPlateauSeconds  func() int    `cfggo:"run-after-plateau-seconds" default:"0" help:"Auto mode: keep sending for this many extra seconds after convergence is detected, to sample the steady state a little longer before stopping (0 = stop immediately on convergence)"`
	AllTestSizes            func() bool   `cfggo:"all-test-sizes" default:"false" help:"Run all test sizes including small/medium for TCP/TLS tests"`
	Impair                  func() string `cfggo:"impair" default:"" help:"Emulate network impairment on client-sent UDP packets (the upload leg), without OS-specific tooling: loss=0.5%,delay=50ms,jitter=10ms,reorder=0.1% (any subset; delay and jitter up to 10s; omit for none)"`

	PCAPExport         func() string `cfggo:"pcap" default:"" help:"Export packet capture to specified PCAP file"`
	PCAPFilter         func() string `cfggo:"pcap-filter" default:"" help:"Custom BPF filter for packet capture (auto-generated if empty)"`
	PCAPBufferSize     func() int    `cfggo:"pcap-buffer-size" default:"10000" help:"PCAP ring buffer size in packets"`
	PCAPMaxSize        func() int64  `cfggo:"pcap-max-size" default:"104857600" help:"Maximum size in bytes of a --pcap file (100MB default); automatic captures rotate instead (--pcap-ring-mb)"`
	PCAPAuto           func() bool   `cfggo:"pcap-auto" default:"true" help:"Automatically capture when supported and no explicit --pcap path is provided, into a rotating ring of pcap segments in the temp directory (netsplain_server_*, netsplain_client_<family>_*) with a JSON index. The oldest segments are deleted to stay within --pcap-ring-mb per kind, across runs; segments covering investigation trials and lossy connections (server) or a run with a detected problem or an investigation (client) are pinned and kept, up to --pcap-pinned-mb. Where the capture and its index are is printed at the end of the run (server: at shutdown)"`
	PCAPDir            func() string `cfggo:"pcap-dir" default:"" help:"Automatic capture: directory for the segments and their index (empty = the temp directory)"`
	PCAPSegmentMB      func() int    `cfggo:"pcap-segment-mb" default:"0" help:"Automatic capture: segment size in MB (0 = 32 on the server, 16 on the client)"`
	PCAPRingMB         func() int    `cfggo:"pcap-ring-mb" default:"0" help:"Automatic capture: total MB kept per kind, pinned segments included (0 = 256 on the server, 128 on the client)"`
	PCAPPinnedMB       func() int    `cfggo:"pcap-pinned-mb" default:"0" help:"Automatic capture: MB of pinned segments kept; beyond it the oldest are no longer pinned, starting with the client that has the most (0 = half of --pcap-ring-mb)"`
	PCAPRotateSeconds  func() int    `cfggo:"pcap-rotate-seconds" default:"0" help:"Automatic capture: close a segment once its first packet is this many seconds old, even if it is small (0 = 300)"`
	PCAPFullPackets    func() bool   `cfggo:"pcap-full-packets" default:"false" help:"Capture whole packets instead of headers only (128 bytes). Applies to every client and server capture (automatic, --pcap FILE and bufferbloat). Off by default: headers carry every analysis netsplain does, and whole packets cost CPU and disk that can limit throughput on fast links"`
	AnalyzePCAP        func() string `cfggo:"analyze-pcap" default:"" help:"Analyze existing captures and exit: a .pcap/.pcapng file, a rotating capture's <set>.index.json (all its segments) or a directory (every capture set and loose capture in it). Reports TCP loss and recovery, handshake options and MSS, ECN/DSCP marking and UDP sequence per flow, with actionable findings; --json prints the JSON report only"`
	AnalyzePCAPPeer    func() string `cfggo:"analyze-pcap-peer" default:"" help:"--analyze-pcap: the other end's capture of the same flows (file or index), to show what changed between the two capture points: MSS clamping, stripped options, DSCP/ECN rewrites, hop counts, NAT and loss on the path"`
	AnalyzePCAPFrom    func() string `cfggo:"analyze-pcap-from" default:"" help:"--analyze-pcap: analyze only packets at or after this time (RFC 3339, e.g. 2025-01-01T07:00:00Z)"`
	AnalyzePCAPTo      func() string `cfggo:"analyze-pcap-to" default:"" help:"--analyze-pcap: analyze only packets at or before this time (RFC 3339)"`
	AnalyzePCAPLocal   func() string `cfggo:"analyze-pcap-local" default:"" help:"--analyze-pcap: comma-separated addresses of the host that captured (default: this host's interface addresses, else inferred from TTLs)"`
	PCAPAnalyze        func() bool   `cfggo:"pcap-analyze" default:"true" help:"After each address's tests, analyze the run's own capture (automatic or --pcap, headers only, at most 256 MB) for TCP loss and recovery, handshake options and MSS, ECN/DSCP marking and UDP sequence; notable findings are printed as PCAP ANALYSIS and pin the capture segments; every result is in the JSON as pcap_analysis"`
	UseBPF             func() bool   `cfggo:"use-bpf" default:"false" help:"Client, Linux: also collect kernel metrics of the tests' own flows with eBPF (TCP smoothed RTT, retransmissions, queueing delay, dropped packets and why). Needs root, or CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN; without them, or on another OS, the run says so and goes on"`
	UseXDP             func() bool   `cfggo:"use-xdp" default:"false" help:"Client, Linux: --use-bpf, and also count the server's packets at XDP as they reach the interface. The XDP program turns GRO off on that interface while the tests run, which can lower the download rate"`
	MaxConcurrentTests func() int    `cfggo:"max-concurrent-tests" default:"8" help:"Maximum number of tests to run concurrently"`
	AllTests           func() bool   `cfggo:"all-tests" default:"true" help:"Run all tests by default when none specified"`
	NoParallel         func() bool   `cfggo:"no-parallel" default:"false" help:"Disable parallel execution of tests"`

	SmallPayloadSize  func() int  `cfggo:"small-payload-size" default:"0" help:"Small payload size in bytes"`
	MediumPayloadSize func() int  `cfggo:"medium-payload-size" default:"0" help:"Medium payload size in bytes"`
	LargePayloadSize  func() int  `cfggo:"large-payload-size" default:"0" help:"Large payload size in bytes"`
	UseTCPFastOpen    func() bool `cfggo:"use-tcp-fast-open" default:"true" help:"Use TCP Fast Open for every TCP and TLS test connection (tcp, tls, tcp-fastopen, tls-fastopen) when this host supports it. A startup probe checks each server; a TFO problem the probe or the tests detect is reported and triggers the TCP Fast Open investigation. false disables TFO and its detection everywhere"`
	Investigate       func() bool `cfggo:"investigate" default:"false" help:"Run every investigation mode for each server address even when no problem was detected: TCP Fast Open path localisation (TFO vs plain trials with failure rates, flow stickiness, hop walk), MSS clamp hop walk and the full 64-value DSCP map. Without it an investigation runs only when its problem detector fires, e.g. TCP Fast Open connections stalling"`
}

// parseHostPort extracts host and port from a string. If no port is present, returns the host and defaultPort.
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

	if _, err := netip.ParseAddr(s); err == nil {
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

// GetAddressesFor resolves an explicit server address (host or host:port)
// using the same rules as GetClientAddresses. This lets callers (e.g. the
// interactive UI's server configuration screen) test against an address that
// was entered at runtime rather than only the --client flag.
func (c *Config) GetAddressesFor(address string) (string, netip.Addr, netip.Addr, error) {
	return c.getAddresses(address)
}

func (c *Config) getAddresses(address string) (string, netip.Addr, netip.Addr, error) {
	host, _, err := parseHostPort(address, c.TCPPort())
	if err != nil {
		iqlog.Errorf("GetClientAddresses parseHostPort(%s): %v", address, err)
		return "", netip.Addr{}, netip.Addr{}, err
	}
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
		iqlog.Errorf("GetClientAddresses ParseAddr: %v", err)
	}

	ips, err := lookupIP(host)
	if err != nil {
		iqlog.Errorf("GetClientAddresses lookupIP(%s): %v", host, err)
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

		addr = addr.Unmap()
		switch {
		case addr.Is4() && !ipv4.IsValid():
			ipv4 = addr

		case addr.Is6() && !ipv6.IsValid():
			ipv6 = addr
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

// defaultServerPort is the default of both --tcp-port and --udp-port.
const defaultServerPort = 5201

// PortsFor returns the ports to test the server at address (host or
// host:port) on. A port in it stands for TCP and UDP, except for the one
// that --tcp-port or --udp-port sets to something other than the default
// they share.
func (c *Config) PortsFor(address string) (tcp, udp int, err error) {
	_, port, err := parseHostPort(address, 0)
	if err != nil {
		return 0, 0, err
	}
	if port < 0 || port > 65535 {
		return 0, 0, fmt.Errorf("invalid port %d in %s: must be between 1 and 65535", port, address)
	}
	tcp, udp = c.TCPPort(), c.UDPPort()
	if port == 0 {
		return tcp, udp, nil
	}
	if tcp == defaultServerPort {
		tcp = port
	}
	if udp == defaultServerPort {
		udp = port
	}
	return tcp, udp, nil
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
	case "tcp", "tls", "quic":
	case "udp":
	default:
		return fmt.Errorf("BufferBloat test protocol must be one of: tcp, tls, udp, quic")
	}

	if c.Duration() <= 0 {
		return fmt.Errorf("duration must be greater than 0 seconds")
	}
	for _, f := range []struct {
		name string
		v    int
	}{
		{"pcap-segment-mb", intAccessor(c.PCAPSegmentMB)},
		{"pcap-ring-mb", intAccessor(c.PCAPRingMB)},
		{"pcap-pinned-mb", intAccessor(c.PCAPPinnedMB)},
		{"pcap-rotate-seconds", intAccessor(c.PCAPRotateSeconds)},
	} {
		if f.v < 0 {
			return fmt.Errorf("%s must not be negative", f.name)
		}
	}
	if c.Duration() > common.MaxTestDurationSeconds {
		return fmt.Errorf("duration must not exceed %d seconds", common.MaxTestDurationSeconds)
	}
	if c.MonitoringInterval() <= 0 {
		return fmt.Errorf("monitoring-interval must be at least 1 second")
	}
	if err := validateMTUValue("mtu", c.MTU()); err != nil {
		return err
	}
	if err := validateMTUValue("mtu-hint", c.MTUHint()); err != nil {
		return err
	}
	if v := c.UDPPacketSize(); v < MinUDPPacketSize || v > MaxUDPPacketSize {
		return fmt.Errorf("udp-packet must be between %d and %d bytes", MinUDPPacketSize, MaxUDPPacketSize)
	}
	if v := c.QoSDSCP(); v < 0 || v > 63 {
		return fmt.Errorf("qos-dscp must be between 0 and 63")
	}
	if c.UDPBandwidth() <= 0 {
		return fmt.Errorf("udp-bandwidth must be greater than 0 Mbps")
	}
	if c.QoSBandwidth() <= 0 {
		return fmt.Errorf("qos-bandwidth must be greater than 0 Mbps")
	}
	if c.APIRateLimit() <= 0 {
		return fmt.Errorf("api-rate-limit must be at least 1 request per minute")
	}
	if _, err := common.ParseImpairment(c.Impair()); err != nil {
		return fmt.Errorf("impair: %w", err)
	}
	if _, err := c.AnomalyThresholdValue(); err != nil {
		return fmt.Errorf("anomaly-threshold: %w", err)
	}
	if err := c.validateMPQUIC(); err != nil {
		return err
	}
	if err := c.validateAnalyzePCAP(); err != nil {
		return err
	}

	return nil
}

// validateAnalyzePCAP checks the --analyze-pcap* flags, so a malformed
// time or address fails at startup with the flag's name rather than after
// the captures were resolved.
func (c *Config) validateAnalyzePCAP() error {
	if _, _, err := c.AnalyzePCAPWindow(); err != nil {
		return err
	}
	if _, err := c.AnalyzePCAPLocalAddrs(); err != nil {
		return err
	}
	if stringAccessor(c.AnalyzePCAPPeer) != "" && stringAccessor(c.AnalyzePCAP) == "" {
		return fmt.Errorf("analyze-pcap-peer needs --analyze-pcap: the peer capture is compared with it")
	}
	return nil
}

// AnalyzePCAPWindow parses --analyze-pcap-from and --analyze-pcap-to (RFC
// 3339); a zero time leaves that side of the window open.
func (c *Config) AnalyzePCAPWindow() (from, to time.Time, err error) {
	if v := strings.TrimSpace(stringAccessor(c.AnalyzePCAPFrom)); v != "" {
		if from, err = time.Parse(time.RFC3339, v); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("analyze-pcap-from: %w", err)
		}
	}
	if v := strings.TrimSpace(stringAccessor(c.AnalyzePCAPTo)); v != "" {
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("analyze-pcap-to: %w", err)
		}
	}
	if !from.IsZero() && !to.IsZero() && !to.After(from) {
		return time.Time{}, time.Time{}, fmt.Errorf("analyze-pcap-to must be after analyze-pcap-from")
	}
	return from, to, nil
}

// AnalyzePCAPLocalAddrs parses --analyze-pcap-local, a comma-separated
// list of IP addresses; nil when unset.
func (c *Config) AnalyzePCAPLocalAddrs() ([]netip.Addr, error) {
	var out []netip.Addr
	for _, part := range strings.Split(stringAccessor(c.AnalyzePCAPLocal), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("analyze-pcap-local: %w", err)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// validateMPQUIC checks the --mp-quic* flags when MP-QUIC is enabled; they
// are ignored otherwise. The port shares the UDP space with the UDP and
// QUIC test ports, so a clash would only surface as a listener failure on
// the server or a handshake against the wrong protocol on the client.
// Local addresses are client-only, so a server does not check them.
func (c *Config) validateMPQUIC() error {
	if !c.MPQUICEnabled() {
		return nil
	}
	port := intAccessor(c.MPQUICPort)
	if port < 1 || port > 65535 {
		return fmt.Errorf("mp-quic-port must be between 1 and 65535")
	}
	if port == intAccessor(c.QUICPort) {
		return fmt.Errorf("mp-quic-port must differ from quic-port (%d): the MP-QUIC listener cannot share the standard QUIC socket", port)
	}
	if port == intAccessor(c.UDPPort) {
		return fmt.Errorf("mp-quic-port must differ from udp-port (%d)", port)
	}
	o := c.RequestMPQUIC()
	if o.MaxPaths < 1 || o.MaxPaths > common.MaxMPQUICMaxPaths {
		return fmt.Errorf("mp-quic-max-paths must be between 1 and %d", common.MaxMPQUICMaxPaths)
	}
	if c.ServerMode != nil && c.ServerMode() {
		o.LocalAddrs = nil
	}
	return common.ValidateMPQUICOptions(o, runtime.GOOS)
}

// AnomalyThresholdValue parses --anomaly-threshold. It is a string flag (see
// the field's comment) so Validate can report a malformed value with a
// clear "anomaly-threshold: ..." error instead of cfggo's generic one.
func (c *Config) AnomalyThresholdValue() (float64, error) {
	v := stringAccessor(c.AnomalyThreshold)
	if v == "" {
		v = "3.0"
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, err
	}
	// Nothing ever reaches a threshold of NaN or infinity, so either would
	// turn alerting off without a word.
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return 0, fmt.Errorf("must be a number greater than 0")
	}
	return f, nil
}

func (c *Config) RequestMonitoringInterval() int   { return intAccessor(c.MonitoringInterval) }
func (c *Config) RequestTestMode() string          { return stringAccessor(c.Mode) }
func (c *Config) RequestAutoShortTermSeconds() int { return intAccessor(c.AutoShortTermSeconds) }
func (c *Config) RequestAutoLongTermSeconds() int  { return intAccessor(c.AutoLongTermSeconds) }
func (c *Config) RequestMinAutoRunSeconds() int    { return intAccessor(c.MinAutoRunSeconds) }
func (c *Config) RequestMaxTimeToPlateauSeconds() int {
	return intAccessor(c.MaxTimeToPlateauSeconds)
}
func (c *Config) RequestRunAfterPlateauSeconds() int { return intAccessor(c.RunAfterPlateauSeconds) }
func (c *Config) RequestPCAPFilter() string          { return stringAccessor(c.PCAPFilter) }
func (c *Config) RequestPCAPBufferSize() int         { return intAccessor(c.PCAPBufferSize) }
func (c *Config) RequestPCAPMaxSize() int64          { return int64Accessor(c.PCAPMaxSize) }
func (c *Config) RequestPCAPFullPackets() bool {
	return c.PCAPFullPackets != nil && c.PCAPFullPackets()
}
func (c *Config) RequestImpair() string { return stringAccessor(c.Impair) }
func (c *Config) RequestOneWay() bool   { return c.OneWay != nil && c.OneWay() }
func (c *Config) RequestUseTCPFastOpen() bool {
	if c.UseTCPFastOpen == nil {
		return true
	}
	return c.UseTCPFastOpen()
}

// MPQUICEnabled reports --mp-quic: the server opens its MP-QUIC listener
// and the client adds the MP-QUIC test to its run.
func (c *Config) MPQUICEnabled() bool { return c.MPQUIC != nil && c.MPQUIC() }

// RequestMPQUIC implements common.MPQUICConfig: the --mp-quic-* settings,
// whether or not --mp-quic is on (zero fields mean the defaults).
func (c *Config) RequestMPQUIC() common.MPQUICOptions {
	o := common.MPQUICOptions{
		Port:      intAccessor(c.MPQUICPort),
		Scheduler: stringAccessor(c.MPQUICScheduler),
		MaxPaths:  intAccessor(c.MPQUICMaxPaths),
	}
	for _, f := range strings.Split(stringAccessor(c.MPQUICLocalAddrs), ",") {
		if f = strings.TrimSpace(f); f != "" {
			o.LocalAddrs = append(o.LocalAddrs, f)
		}
	}
	return o
}

// RequestInvestigate implements common.InvestigateConfig: requests built
// from this config run detector-triggered investigations, and every
// investigation with --investigate.
func (c *Config) RequestInvestigate() bool { return c.Investigate != nil && c.Investigate() }

// ServerTLSListener reports whether the server should open its TLS
// listener: on by default (--tls-listener), and always when --use-tls
// makes it required.
func (c *Config) ServerTLSListener() bool {
	return (c.TLSListener == nil || c.TLSListener()) || (c.UseTLS != nil && c.UseTLS())
}

func intAccessor(f func() int) int {
	if f == nil {
		return 0
	}
	return f()
}

func int64Accessor(f func() int64) int64 {
	if f == nil {
		return 0
	}
	return f()
}

func stringAccessor(f func() string) string {
	if f == nil {
		return ""
	}
	return f()
}

// MTU bounds accepted for --mtu and --mtu-hint (0 means auto/unset). 68 is
// the IPv4 minimum link MTU; below that the TCP payload alignment divides by
// zero or goes negative.
const (
	MinMTU = 68
	MaxMTU = 65535
)

// UDP payload bounds accepted for --udp-packet: room for the 20-byte test
// header (sequence, flags, timestamp and payload checksum; see
// common.UDPDataHeaderLen), and the largest payload that fits one IPv4
// datagram. They are the bounds the client and server clamp to.
const (
	MinUDPPacketSize = common.MinUDPPacketSize
	MaxUDPPacketSize = common.MaxUDPPacketSize
)

func validateMTUValue(flag string, v int) error {
	if v == 0 {
		return nil
	}
	if v < MinMTU || v > MaxMTU {
		return fmt.Errorf("%s must be 0 (auto) or between %d and %d", flag, MinMTU, MaxMTU)
	}
	return nil
}

// NewConfig loads and initializes measurement settings.
func NewConfig() (*Config, error) {
	cfg := &Config{}

	if err := cfg.Init(cfg, cfggo.WithDefaultFileConfig("netsplain.json"), cfggo.WithAutoSave(context.Background())); err != nil {
		return nil, fmt.Errorf("failed to initialise configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}
