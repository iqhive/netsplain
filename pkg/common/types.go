package common

import "time"

// TestType identifies a measurement protocol or operation.
type TestType string

const (
	TCPTest         TestType = "tcp"
	TCPFastOpenTest TestType = "tcp_fastopen"
	TLSFastOpenTest TestType = "tls_fastopen"
	UDPTest         TestType = "udp"
	MTUTest         TestType = "mtu"
	MSSClampTest    TestType = "mss_clamp"
)

// Direction labels which leg of a bidirectional throughput test a TestResult
// describes. The two legs are measured one after the other on the same
// client-established connection and are never combined into one figure.
type Direction string

const (
	// DirectionUpload is client -> server: the top-level result of every
	// tcp, tcp_fastopen, tls_fastopen, udp and quic throughput test.
	DirectionUpload Direction = "upload"
	// DirectionDownload is server -> client: the nested TestResult.Download.
	DirectionDownload Direction = "download"
)

// TestSize selects a configured measurement payload size.
type TestSize string

const (
	SmallTest  TestSize = "small"
	MediumTest TestSize = "medium"
	LargeTest  TestSize = "large"
)

const (
	QUICTest TestType = "quic"
	// MPQUICTest is the multipath QUIC throughput test (--mp-quic): the
	// QUIC test's framed protocol over the MP-QUIC transport on its own
	// UDP port (see mpquic.go). Its results carry TestResult.MPQUIC.
	MPQUICTest TestType = "mp_quic"
	// QUICEchoTest is the QUIC session type used for latency echo probes
	// (bufferbloat); it is distinct from QUICTest so the server can route
	// throughput sessions to the throughput handler.
	QUICEchoTest    TestType = "quic_echo"
	DNSTest         TestType = "dns"
	HTTPTest        TestType = "http"
	QoSTest         TestType = "qos"
	BufferbloatTest TestType = "bufferbloat"
	// ProbeTest is the request a client sends on its TCP Fast Open
	// detection connections; the server answers it and closes.
	ProbeTest TestType = "probe"
	// TFOInvestigation labels the result of the TCP Fast Open path
	// investigation (see InvestigationReport). Investigation results live
	// in TestSummary.Investigations / MultiTestResults.Investigations, never
	// in the per-test result lists, so they do not count as tests.
	TFOInvestigation TestType = "tfo_investigation"
)

// QUICSinkMode is the QUIC session mode in which the server discards the
// raw stream (the bufferbloat load generator's session).
const QUICSinkMode = "sink"

// TestResult records the observations from one measurement.
type TestResult struct {
	Type TestType `json:"type"`
	// Address is the server address (IPv4 or IPv6 literal) this result was
	// measured against; dual-stack runs produce one result per family.
	Address string `json:"address,omitempty"`
	// Direction is "upload" on the top-level object of every tcp,
	// tcp_fastopen, tls_fastopen, udp and quic throughput result and
	// "download" on Download. Other test types leave it empty.
	Direction Direction `json:"direction,omitempty"`
	// Download is the server->client leg measured on the same connection
	// right after the upload leg. nil when the run was --one-way or the leg
	// failed (DownloadError then says why). Download.Download is always nil.
	Download *TestResult `json:"download,omitempty"`
	// DownloadError is set when a bidirectional run measured the upload leg
	// but the download leg failed; the upload figures are still valid.
	DownloadError string `json:"download_error,omitempty"`
	// Aborted is set on a download leg the server ended early:
	// "liveness-stopped" (UDP: no keepalive for UDPDownloadLivenessTimeout),
	// "write-stalled" (TCP/QUIC: a server write made no progress for the
	// write timeout) or "cancelled" (UDP: the server was stopping, or the
	// client's Done reached it while it was still sending). The figures
	// cover the window that was measured.
	Aborted       string    `json:"aborted,omitempty"`
	Size          TestSize  `json:"size"`
	Parallel      int       `json:"parallel"`
	StartTime     time.Time `json:"start-time"`
	EndTime       time.Time `json:"end-time"`
	Duration      float64   `json:"duration-seconds"`
	BytesSent     int64     `json:"bytes-sent"`
	BytesReceived int64     `json:"bytes-received"`

	MinThroughput    float64 `json:"min-throughput-mbps"`
	MeanThroughput   float64 `json:"mean-throughput-mbps"`
	MedianThroughput float64 `json:"median-throughput-mbps"`
	MaxThroughput    float64 `json:"max-throughput-mbps"`

	MinLatency    float64 `json:"min-latency-ms,omitempty"`
	MeanLatency   float64 `json:"mean-latency-ms,omitempty"`
	MedianLatency float64 `json:"median-latency-ms,omitempty"`
	MaxLatency    float64 `json:"max-latency-ms,omitempty"`

	MinJitter    float64 `json:"min-jitter-ms,omitempty"`
	MeanJitter   float64 `json:"mean-jitter-ms,omitempty"`
	MedianJitter float64 `json:"median-jitter-ms,omitempty"`
	MaxJitter    float64 `json:"max-jitter-ms,omitempty"`
	JitterP95    float64 `json:"jitter-p95-ms,omitempty"`
	JitterP99    float64 `json:"jitter-p99-ms,omitempty"`

	TimeToFirstByte float64 `json:"time-to-first-byte-ms,omitempty"`

	PacketsSent     int64 `json:"packets-sent,omitempty"`
	PacketsReceived int64 `json:"packets-received,omitempty"`
	// PacketsLost, PacketsReordered and PayloadCorrupted are a disjoint
	// partition of the anomalous UDP packets the receiver saw on one leg:
	// every anomalous datagram belongs to exactly one bucket, while a clean,
	// in-order datagram belongs to none. Lost counts sequence
	// numbers that never arrived, each missing number once (a gap of N adds
	// N); Reordered counts arrivals behind the high-water mark that did not
	// fill a gap already counted as lost; PayloadCorrupted counts datagrams
	// whose stamped CRC32 does not match, whatever their position.
	// Packet Loss = the sum of all three.
	PacketsLost      int64   `json:"packets-lost,omitempty"`
	PacketsReordered int64   `json:"packets-reordered,omitempty"`
	PacketLoss       float64 `json:"packet-loss-percent,omitempty"`
	// PayloadCorrupted is the checksum-failure bucket alone: a datagram
	// whose payload CRC32 did not match the stamped value.
	PayloadCorrupted int64 `json:"payload-corrupted-packets,omitempty"`

	// TCPSendBufferKB is the socket send buffer size (SO_SNDBUF) actually in
	// effect for a TCP test connection, in KB. TCPSendBufferIsOSDefault is
	// true when --tcp-buffer was left unset (0): the value was then read
	// back from the OS after connecting, rather than being the size the
	// client requested, and reflects whatever the kernel's autotuning
	// picked (net.core.wmem_default and friends on Linux).
	TCPSendBufferKB          int  `json:"tcp-send-buffer-kb,omitempty"`
	TCPSendBufferIsOSDefault bool `json:"tcp-send-buffer-is-os-default,omitempty"`

	// CongestionControl is the algorithm that governed this leg's sender
	// (TCP, TLS and their Fast Open variants, QUIC and MP-QUIC): on the
	// top-level (upload) result the client's, on Download the server's.
	// nil when not determined; on a download leg from a server that
	// predates the field, the client fills Source unknown with Detail
	// DetailOlderServer (see congestion.go).
	CongestionControl *CongestionControl `json:"congestion_control,omitempty"`
	// CapturePressure is set on a leg during which a packet capture, the
	// client's or the server's (one entry per side), may have limited the
	// throughput (see capture_pressure.go).
	CapturePressure []CapturePressure `json:"capture_pressure,omitempty"`
	// MPQUIC is the multipath report of an mp_quic result's leg: whether
	// multipath was negotiated, the scheduler and per-path statistics.
	MPQUIC *MPQUICInfo `json:"mp_quic,omitempty"`

	MTU int `json:"mtu,omitempty"`

	DNSLookupTime    float64 `json:"dns_lookup_time_ms,omitempty"`
	TCPConnectTime   float64 `json:"tcp_connect_time_ms,omitempty"`
	TLSHandshakeTime float64 `json:"tls_handshake_time_ms,omitempty"`
	HTTPStatusCode   int     `json:"http_status_code,omitempty"`
	ResponseSize     int64   `json:"response_size_bytes,omitempty"`
	RequestSize      int64   `json:"request_size_bytes,omitempty"`

	FastOpenSuccessful bool `json:"fast_open_successful,omitempty"`
	// FastOpenAttempted is set by the Fast Open test paths; a result without
	// it came from the plain TCP/TLS fallback used when Fast Open is
	// unavailable, and must not be presented as a Fast Open measurement.
	FastOpenAttempted bool  `json:"fast_open_attempted,omitempty"`
	FastOpenDataSent  int64 `json:"fast_open_data_sent,omitempty"`
	// FastOpenStreams counts the upload streams that dialled with TCP Fast
	// Open (the plain TCP and TLS tests do too when --use-tcp-fast-open is
	// on), FastOpenUsedStreams those whose SYN data the server acked
	// (kernel verdict) and FastOpenStalledStreams those whose upload matched
	// the TFO stall signature (see TCPStreamDiag.Stalled).
	FastOpenStreams        int `json:"fast_open_streams,omitempty"`
	FastOpenUsedStreams    int `json:"fast_open_used_streams,omitempty"`
	FastOpenStalledStreams int `json:"fast_open_stalled_streams,omitempty"`
	// TCPStreams is the per-stream kernel view (client TCP_INFO, and the
	// server's view when it reports one) of a TCP/TLS throughput test's
	// upload leg; the TCP Fast Open problem detector reads it.
	TCPStreams []TCPStreamDiag `json:"tcp_streams,omitempty"`
	// ServerConn is the server's view of one test connection. It is only
	// carried on the wire, on the per-connection result a server sends
	// back; the client moves it into TCPStreams[i].Server.
	ServerConn *ServerConnInfo `json:"server_conn,omitempty"`
	// Investigation is set on investigation results only.
	Investigation *InvestigationReport `json:"investigation,omitempty"`
	MTUHint       int                  `json:"mtu_hint,omitempty"`

	DSCPSent     int  `json:"dscp_sent,omitempty"`
	DSCPReceived int  `json:"dscp_received,omitempty"`
	DSCPRemarked bool `json:"dscp_remarked,omitempty"`
	// DSCPNotMarked is set instead of DSCPRemarked when the client could not
	// give its packets DSCPSent, so what arrived says nothing about the path.
	DSCPNotMarked bool                   `json:"dscp_not_marked,omitempty"`
	DSCPHistogram map[int]uint64         `json:"dscp_histogram,omitempty"`
	QoSResults    map[string]interface{} `json:"qos_results,omitempty"`

	TCPRetransmissions        uint32 `json:"tcp_retransmissions,omitempty"`
	TCPTotalRetransmissions   uint32 `json:"tcp_total_retransmissions,omitempty"`
	TCPFastRetransmissions    uint32 `json:"tcp_fast_retransmissions,omitempty"`
	TCPTimeoutRetransmissions uint32 `json:"tcp_timeout_retransmissions,omitempty"`
	TCPRTOTimeouts            uint16 `json:"tcp_rto_timeouts,omitempty"`
	TCPRTORecoveries          uint16 `json:"tcp_rto_recoveries,omitempty"`
	TCPRTORecoveryTime        uint32 `json:"tcp_rto_recovery_time_ms,omitempty"`
	TCPRetransmitMethod       string `json:"tcp_retransmit_method,omitempty"`

	MSSClampDetected bool                `json:"mss_clamp_detected,omitempty"`
	MSSClampHop      int                 `json:"mss_clamp_hop,omitempty"`
	MSSClampResults  []MSSClampHopResult `json:"mss_clamp_results,omitempty"`

	IntervalMetrics []IntervalMetric `json:"interval_metrics,omitempty"`

	BaselineLatencyMs         float64 `json:"baseline_latency_ms,omitempty"`
	DownlinkLoadedLatencyMs   float64 `json:"downlink_loaded_latency_ms,omitempty"`
	BaselineUplinkLatencyMs   float64 `json:"baseline_uplink_latency_ms,omitempty"`
	BaselineDownlinkLatencyMs float64 `json:"baseline_downlink_latency_ms,omitempty"`
	LoadedUplinkLatencyMs     float64 `json:"loaded_uplink_latency_ms,omitempty"`
	LoadedDownlinkLatencyMs   float64 `json:"loaded_downlink_latency_ms,omitempty"`
	LoadedLatencyMs           float64 `json:"loaded_latency_ms,omitempty"`

	BaselineJitterMs       float64 `json:"baseline_jitter_ms,omitempty"`
	DownlinkLoadedJitterMs float64 `json:"downlink_loaded_jitter_ms,omitempty"`

	BaselineLossPct       float64 `json:"baseline_loss_pct,omitempty"`
	DownlinkLoadedLossPct float64 `json:"downlink_loaded_loss_pct,omitempty"`

	LoadedThroughputDownlinkMbps float64 `json:"loaded_throughput_downlink_mbps,omitempty"`
	LoadedThroughputUplinkMbps   float64 `json:"loaded_throughput_uplink_mbps,omitempty"`
	// Per-direction average and maximum throughput
	AvgThroughputUplinkMbps   float64 `json:"avg_throughput_uplink_mbps,omitempty"`
	MaxThroughputUplinkMbps   float64 `json:"max_throughput_uplink_mbps,omitempty"`
	AvgThroughputDownlinkMbps float64 `json:"avg_throughput_downlink_mbps,omitempty"`
	MaxThroughputDownlinkMbps float64 `json:"max_throughput_downlink_mbps,omitempty"`

	BufferbloatMs       float64           `json:"bufferbloat_ms,omitempty"`
	SuitabilityUnloaded map[string]string `json:"suitability_unloaded,omitempty"`
	SuitabilityLoaded   map[string]string `json:"suitability_loaded,omitempty"`
	// Per-direction loaded verdicts; SuitabilityLoaded is the worse of the
	// two.
	SuitabilityLoadedDownlink map[string]string `json:"suitability_loaded_downlink,omitempty"`
	SuitabilityLoadedUplink   map[string]string `json:"suitability_loaded_uplink,omitempty"`

	BBProtocolLoad    string `json:"bb_protocol_load,omitempty"`
	BBProtocolTest    string `json:"bb_protocol_test,omitempty"`
	BBThreadsUplink   int    `json:"bb_threads_uplink,omitempty"`
	BBThreadsDownlink int    `json:"bb_threads_downlink,omitempty"`
	// BBCongestionUplink / BBCongestionDownlink are the congestion control
	// of the bufferbloat load's sender per phase: the client's on the
	// uplink, the server's on the downlink (unknown when the server omits it).
	BBCongestionUplink   *CongestionControl `json:"bb_congestion_uplink,omitempty"`
	BBCongestionDownlink *CongestionControl `json:"bb_congestion_downlink,omitempty"`

	ECNECT0 uint64 `json:"ecn_ect0_packets,omitempty"`
	ECNECT1 uint64 `json:"ecn_ect1_packets,omitempty"`
	ECNCE   uint64 `json:"ecn_ce_packets,omitempty"`
}

// SetAddress stamps the result and its download leg with the server address,
// so a dual-stack run labels both legs with the family it measured.
func (r *TestResult) SetAddress(addr string) {
	r.Address = addr
	if r.Download != nil {
		r.Download.Address = addr
	}
}

// SetType relabels the result and its download leg (the Fast Open paths
// measure over a plain TCP/TLS connection and relabel afterwards).
func (r *TestResult) SetType(t TestType) {
	r.Type = t
	if r.Download != nil {
		r.Download.Type = t
	}
}

type IntervalMetric struct {
	Timestamp   time.Time `json:"timestamp"`
	Throughput  float64   `json:"throughput_mbps"`
	Latency     float64   `json:"latency_ms,omitempty"`
	Jitter      float64   `json:"jitter_ms,omitempty"`
	PacketsSent int64     `json:"packets_sent"`
	BytesSent   int64     `json:"bytes_sent"`
	// BytesReceived/PacketsReceived are filled by a download leg's interval
	// series (the client counts what it received); BytesSent/PacketsSent stay
	// 0 there, and vice versa for the upload leg.
	BytesReceived   int64 `json:"bytes_received,omitempty"`
	PacketsReceived int64 `json:"packets_received,omitempty"`
}

type TCPTestParams struct {
	Size        TestSize `json:"size"`
	PayloadSize int      `json:"payload_size"`
	Parallel    int      `json:"parallel"`
	Duration    int      `json:"duration"`
	BufferSize  int      `json:"buffer_size"`
	UseFastOpen bool     `json:"use_fast_open,omitempty"`
	MTUHint     int      `json:"mtu_hint,omitempty"`
	UseTLS      bool     `json:"use_tls,omitempty"`
	// OneWay skips the download leg (upload only). The zero value is
	// bidirectional because these params are built as bare literals
	// throughout the CLI, TUI and API.
	OneWay bool `json:"one_way,omitempty"`
	// NoFastOpen stops the plain TCP and TLS tests from dialling with TCP
	// Fast Open. The zero value keeps TFO on (subject to
	// --use-tcp-fast-open and platform support), for the same bare-literal
	// reason as OneWay. It does not affect UseFastOpen, which selects the
	// dedicated Fast Open test path.
	NoFastOpen bool `json:"no_fast_open,omitempty"`

	MinAutoRunSeconds       int `json:"min_auto_run_seconds,omitempty"`
	MaxTimeToPlateauSeconds int `json:"max_time_to_plateau_seconds,omitempty"`
	RunAfterPlateauSeconds  int `json:"run_after_plateau_seconds,omitempty"`
}

type UDPTestParams struct {
	Size        TestSize `json:"size"`
	PayloadSize int      `json:"payload_size"`
	Duration    int      `json:"duration"`
	Bandwidth   int      `json:"bandwidth"`
	// MTU is the path MTU, when known, so the datagram size can be kept
	// under it. A datagram that has to be fragmented loses the whole
	// datagram whenever any one fragment is lost, which reports far more
	// loss than the path is really causing; 0 means unknown.
	MTU int `json:"mtu,omitempty"`
	// OneWay skips the download leg; see TCPTestParams.OneWay.
	OneWay bool `json:"one_way,omitempty"`

	MinAutoRunSeconds       int `json:"min_auto_run_seconds,omitempty"`
	MaxTimeToPlateauSeconds int `json:"max_time_to_plateau_seconds,omitempty"`
	RunAfterPlateauSeconds  int `json:"run_after_plateau_seconds,omitempty"`
}

type QUICTestParams struct {
	Size     TestSize `json:"size"`
	MTU      int      `json:"mtu"`
	Duration int      `json:"duration"`
	// OneWay skips the download leg; see TCPTestParams.OneWay.
	OneWay bool `json:"one_way,omitempty"`
}

type DNSTestParams struct {
	Queries    int    `json:"queries"`
	Serial     int    `json:"serial"`
	Parallel   int    `json:"parallel"`
	RecordType string `json:"record_type"`
	RecordName string `json:"record_name"`
}

type HTTPTestParams struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	Payload     string `json:"payload"`
	PayloadFile string `json:"payload_file"`
	Queries     int    `json:"queries"`
	Serial      int    `json:"serial"`
	Parallel    int    `json:"parallel"`
}
type BufferbloatTestParams struct {
	Duration         int    `json:"duration"`
	BaselineProbeHz  int    `json:"baseline_probe_hz"`
	LoadBandwidth    int    `json:"load_bandwidth"`
	LoadPacketSize   int    `json:"load_packet_size"`
	ProtoTest        string `json:"proto_test"`
	ProtoLoad        string `json:"proto_load"`
	EnablePCAP       bool   `json:"enable_pcap"`
	Uplink           bool   `json:"uplink"`
	Downlink         bool   `json:"downlink"`
	MTU              int    `json:"mtu"`
	UseTLS           bool   `json:"use_tls"`
	TLSCertFile      string `json:"tls_cert_file"`
	TLSKeyFile       string `json:"tls_key_file"`
	TLSVerifyCert    bool   `json:"tls_verify_cert"`
	TLSSessionResume bool   `json:"tls_session_resume"`
}

type QoSTestParams struct {
	Mode           string `json:"mode"`
	DSCP           int    `json:"dscp"`
	Duration       int    `json:"duration"`
	Bandwidth      int    `json:"bandwidth"`
	NumDSCPPackets int    `json:"num_dscp_packets"`
	AllDSCP        bool   `json:"all_dscp,omitempty"`
}

type MSSClampTestParams struct {
	OriginalMSS int `json:"original_mss"`
	MaxTTL      int `json:"max_ttl"`
}

type MSSClampHopResult struct {
	TTL         int    `json:"ttl"`
	HopAddress  string `json:"hop_address,omitempty"`
	OriginalMSS int    `json:"original_mss"`
	ReceivedMSS int    `json:"received_mss"`
	Clamped     bool   `json:"clamped"`
	Error       string `json:"error,omitempty"`
}

type TestProgress struct {
	TestType TestType `json:"test_type"`
	TestSize TestSize `json:"test_size"`
	// Direction tells the two legs of a bidirectional test apart: the
	// download phase reuses the Status values with Direction set to
	// DirectionDownload and Progress restarting at 0. Empty for tests that
	// have no direction.
	Direction   Direction `json:"direction,omitempty"`
	Progress    float64   `json:"progress"`          // 0.0 to 100.0
	ElapsedTime float64   `json:"elapsed_time"`      // seconds
	CurrentRate float64   `json:"current_rate_mbps"` // current throughput
	PacketsSent int64     `json:"packets_sent"`
	BytesSent   int64     `json:"bytes_sent"`
	// BytesReceived/PacketsReceived are what the client has received so far
	// during a download leg (BytesSent/PacketsSent stay 0 there).
	BytesReceived   int64   `json:"bytes_received,omitempty"`
	PacketsReceived int64   `json:"packets_received,omitempty"`
	LossPct         float64 `json:"loss_pct,omitempty"`
	Status          string  `json:"status"` // "connecting", "running", "finishing"
}

type ProgressCallback func(progress TestProgress)

type PlateauInfo struct {
	TestType    TestType         `json:"test_type"`
	TestSize    TestSize         `json:"test_size"`
	ElapsedTime float64          `json:"elapsed_time_seconds"`
	CurrentRate float64          `json:"current_rate_mbps"`
	Intervals   []IntervalMetric `json:"intervals,omitempty"`
}

type PlateauCallback func(info PlateauInfo)

// TestSummary collects the results of a measurement run.
type TestSummary struct {
	// NetsplainVersion is the client build that produced the summary;
	// ServerVersions the build each probed server address reported in its
	// probe reply, keyed by address (only addresses that were probed, with
	// "unknown" when no version is reported).
	NetsplainVersion string            `json:"netsplain_version,omitempty"`
	ServerVersions   map[string]string `json:"server_versions,omitempty"`
	ServerAddress    string            `json:"server_address"`
	ServerTCPPort    int               `json:"server_tcp_port"`
	ServerTLSPort    int               `json:"server_tls_port"`
	ServerUDPPort    int               `json:"server_udp_port"`
	ServerQUICPort   int               `json:"server_quic_port"`
	// ServerMPQUICPort is the MP-QUIC UDP port, set when --mp-quic ran.
	ServerMPQUICPort int          `json:"server_mp_quic_port,omitempty"`
	ServerDNSPort    int          `json:"server_dns_port"`
	ClientAddress    string       `json:"client_address"`
	StartTime        time.Time    `json:"start_time"`
	EndTime          time.Time    `json:"end_time"`
	Results          []TestResult `json:"results"`
	// Errors lists the selected tests that failed (they produce no result);
	// without it a run whose UDP and QUIC tests failed looked complete.
	Errors []string `json:"errors,omitempty"`
	// Problems lists what the problem detectors found in the results above
	// (no extra traffic), per address; Investigations holds one result per
	// investigation that ran (or was skipped), see InvestigationReport.
	// Neither counts towards "Total tests" or the exit status.
	Problems       []DetectedProblem `json:"problems,omitempty"`
	Investigations []TestResult      `json:"investigations,omitempty"`
	// PCAPAnalysis holds the post-run analysis of each address pass's own
	// capture (pkg/pcap/analyze); not a test.
	PCAPAnalysis []PCAPAnalysis `json:"pcap_analysis,omitempty"`
	// BPFMetrics holds what the kernel counted during each address pass's
	// tests (--use-bpf, pkg/bpfmetrics); not a test.
	BPFMetrics []BPFMetrics `json:"bpf_metrics,omitempty"`
}

// TestRequest consolidates all possible test parameters into a single struct
// to reduce the number of parameters passed between functions
type TestRequest struct {
	// Server connection details
	ServerAddr     string `json:"server_addr"`
	ServerTCPPort  int    `json:"server_tcp_port"`
	ServerTLSPort  int    `json:"server_tls_port"`
	ServerUDPPort  int    `json:"server_udp_port"`
	ServerQUICPort int    `json:"server_quic_port"`

	DNSServerIP   string `json:"dns_server_ip"`
	DNSServerPort int    `json:"server_dns_port"`

	// Client configuration
	Verbose          bool `json:"verbose"`
	UseTLS           bool `json:"use_tls"`
	UseIPv6          bool `json:"use_ipv6"`
	TLSVerifyCert    bool `json:"tls_verify_cert"`
	TLSSessionResume bool `json:"tls_session_resume"`

	// Configuration values mapped from config
	MonitoringInterval int    `json:"monitoring_interval"`
	TestMode           string `json:"test_mode"`
	// OneWay runs the TCP/UDP/QUIC throughput tests upload-only; false (the
	// default) also measures the download leg on the same connection.
	OneWay               bool   `json:"one_way"`
	AutoShortTermSeconds int    `json:"auto_short_term_seconds"`
	AutoLongTermSeconds  int    `json:"auto_long_term_seconds"`
	PCAPFilter           string `json:"pcap_filter"`
	PCAPBufferSize       int    `json:"pcap_buffer_size"`
	PCAPMaxSize          int64  `json:"pcap_max_size"`

	// Test selection and configuration
	TestTypes   []TestType `json:"test_types"` // List of tests to run
	TestType    TestType   `json:"test_type"`  // Primary test type (for single test)
	Size        TestSize   `json:"size"`
	PayloadSize int        `json:"payload_size"`
	Parallel    int        `json:"parallel"`
	Duration    int        `json:"duration"`
	BufferSize  int        `json:"buffer_size"`

	// TCP-specific parameters
	UseFastOpen bool `json:"use_fast_open"`
	// NoFastOpen stops the plain TCP/TLS test path from dialling with TCP
	// Fast Open (see TCPTestParams.NoFastOpen); the zero value keeps it on.
	NoFastOpen              bool `json:"no_fast_open,omitempty"`
	MTUHint                 int  `json:"mtu_hint"`
	MinAutoRunSeconds       int  `json:"min_auto_run_seconds"`
	MaxTimeToPlateauSeconds int  `json:"max_time_to_plateau_seconds"`
	RunAfterPlateauSeconds  int  `json:"run_after_plateau_seconds"`

	// UDP-specific parameters
	Bandwidth int `json:"bandwidth"`
	// ImpairSpec optionally emulates loss, delay, jitter and reordering on
	// UDP packets as the client sends them (see common.ParseImpairment); an
	// empty string means no impairment.
	ImpairSpec string `json:"impair,omitempty"`

	// QUIC-specific parameters
	MTU int `json:"mtu"`

	// MPQUIC holds the MP-QUIC test's settings (port, local addresses,
	// scheduler, path limit); zero fields mean the defaults (see
	// MPQUICOptions.WithDefaults). Copied from an MPQUICConfig by
	// ConfigToTestRequest; API callers may set it directly.
	MPQUIC MPQUICOptions `json:"mp_quic,omitzero"`

	// DNS-specific parameters
	Queries    int    `json:"queries"`
	Serial     int    `json:"serial"`
	RecordType string `json:"record_type"`
	RecordName string `json:"record_name"`

	// HTTP-specific parameters
	Method      string `json:"method"`
	URL         string `json:"url"`
	Payload     string `json:"payload"`
	PayloadFile string `json:"payload_file"`

	// Bufferbloat-specific parameters
	BaselineProbeHz int    `json:"baseline_probe_hz"`
	LoadBandwidth   int    `json:"load_bandwidth"`
	LoadPacketSize  int    `json:"load_packet_size"`
	ProtoTest       string `json:"proto_test"`
	ProtoLoad       string `json:"proto_load"`
	EnablePCAP      bool   `json:"enable_pcap"`
	Uplink          bool   `json:"uplink"`
	Downlink        bool   `json:"downlink"`
	TLSCertFile     string `json:"tls_cert_file"`
	TLSKeyFile      string `json:"tls_key_file"`

	// QoS-specific parameters
	Mode           string `json:"mode"`
	DSCP           int    `json:"dscp"`
	NumDSCPPackets int    `json:"num_dscp_packets"`
	AllDSCP        bool   `json:"all_dscp,omitempty"`

	// MSS Clamp-specific parameters
	OriginalMSS int `json:"original_mss"`
	MaxTTL      int `json:"max_ttl"`

	// Investigate selects when RunTestsWithRequest runs the investigation
	// modes after the tests. The zero value (InvestigateOff) never runs
	// them, so API and scheduled requests, built without a config, add no
	// unrequested traffic; ConfigToTestRequest sets InvestigateAuto, or
	// InvestigateAll with --investigate.
	Investigate InvestigateMode `json:"investigate,omitempty"`
}

// RequestConfig exposes the settings ConfigToTestRequest copies into a
// TestRequest. Request-prefixed methods adapt func-typed config fields,
// which cannot directly satisfy method-based interfaces.
type RequestConfig interface {
	RequestMonitoringInterval() int
	RequestTestMode() string
	RequestAutoShortTermSeconds() int
	RequestAutoLongTermSeconds() int
	RequestMinAutoRunSeconds() int
	RequestMaxTimeToPlateauSeconds() int
	RequestRunAfterPlateauSeconds() int
	RequestPCAPFilter() string
	RequestPCAPBufferSize() int
	RequestPCAPMaxSize() int64
	RequestImpair() string
	RequestOneWay() bool
}

// PCAPFullPacketsConfig is implemented by configuration objects that carry
// --pcap-full-packets (false = every capture records headers only).
type PCAPFullPacketsConfig interface {
	RequestPCAPFullPackets() bool
}

// FastOpenConfig is implemented by configuration objects that can disable
// TCP Fast Open globally (--use-tcp-fast-open=false).
type FastOpenConfig interface {
	RequestUseTCPFastOpen() bool
}

// InvestigateConfig is implemented by configuration objects that carry the
// --investigate flag. A config that implements it opts the request into
// automatic (detector-triggered) investigations; true forces every mode.
type InvestigateConfig interface {
	RequestInvestigate() bool
}

// ConfigToTestRequest creates a TestRequest from client configuration and test parameters
func ConfigToTestRequest(
	serverAddr string, serverTCPPort, serverTLSPort, serverUDPPort, serverQUICPort, serverDNSPort int,
	dnsServer string, verbose, useTLS, useIPv6, tlsVerifyCert, tlsSessionResume bool,
	config interface{},
) *TestRequest {
	tr := &TestRequest{
		ServerAddr:       serverAddr,
		ServerTCPPort:    serverTCPPort,
		ServerTLSPort:    serverTLSPort,
		ServerUDPPort:    serverUDPPort,
		ServerQUICPort:   serverQUICPort,
		DNSServerPort:    serverDNSPort,
		DNSServerIP:      dnsServer,
		Verbose:          verbose,
		UseTLS:           useTLS,
		UseIPv6:          useIPv6,
		TLSVerifyCert:    tlsVerifyCert,
		TLSSessionResume: tlsSessionResume,

		MonitoringInterval:   1,
		TestMode:             "auto",
		AutoShortTermSeconds: 3,
		AutoLongTermSeconds:  5,
		PCAPBufferSize:       10000,
		PCAPMaxSize:          104857600,
	}

	if config != nil {
		if rc, ok := config.(RequestConfig); ok {
			if v := rc.RequestMonitoringInterval(); v > 0 {
				tr.MonitoringInterval = v
			}
			if v := rc.RequestTestMode(); v != "" {
				tr.TestMode = v
			}
			if v := rc.RequestAutoShortTermSeconds(); v > 0 {
				tr.AutoShortTermSeconds = v
			}
			if v := rc.RequestAutoLongTermSeconds(); v > 0 {
				tr.AutoLongTermSeconds = v
			}

			tr.MinAutoRunSeconds = rc.RequestMinAutoRunSeconds()
			tr.MaxTimeToPlateauSeconds = rc.RequestMaxTimeToPlateauSeconds()
			tr.RunAfterPlateauSeconds = rc.RequestRunAfterPlateauSeconds()
			tr.PCAPFilter = rc.RequestPCAPFilter()
			if v := rc.RequestPCAPBufferSize(); v > 0 {
				tr.PCAPBufferSize = v
			}
			if v := rc.RequestPCAPMaxSize(); v > 0 {
				tr.PCAPMaxSize = v
			}
			tr.ImpairSpec = rc.RequestImpair()
			tr.OneWay = rc.RequestOneWay()
		}

		if fc, ok := config.(FastOpenConfig); ok && !fc.RequestUseTCPFastOpen() {
			tr.NoFastOpen = true
		}
		if ic, ok := config.(InvestigateConfig); ok {
			tr.Investigate = InvestigateAuto
			if ic.RequestInvestigate() {
				tr.Investigate = InvestigateAll
			}
		}
		if mc, ok := config.(MPQUICConfig); ok {
			tr.MPQUIC = mc.RequestMPQUIC()
		}

		if configWithInterval, ok := config.(interface{ MonitoringInterval() int }); ok {
			if v := configWithInterval.MonitoringInterval(); v > 0 {
				tr.MonitoringInterval = v
			}
		}

		if cfg, ok := config.(interface {
			Mode() string
			AutoShortTermSeconds() int
			AutoLongTermSeconds() int
		}); ok {
			if cfg.Mode() != "" {
				tr.TestMode = cfg.Mode()
			}
			if cfg.AutoShortTermSeconds() > 0 {
				tr.AutoShortTermSeconds = cfg.AutoShortTermSeconds()
			}
			if cfg.AutoLongTermSeconds() > 0 {
				tr.AutoLongTermSeconds = cfg.AutoLongTermSeconds()
			}
		}

		if configWithPCAP, ok := config.(interface{ PCAPFilter() string }); ok {
			tr.PCAPFilter = configWithPCAP.PCAPFilter()
		}
		if configWithBuffer, ok := config.(interface{ PCAPBufferSize() int }); ok {
			tr.PCAPBufferSize = configWithBuffer.PCAPBufferSize()
		}
		if configWithMaxSize, ok := config.(interface{ PCAPMaxSize() int64 }); ok {
			tr.PCAPMaxSize = configWithMaxSize.PCAPMaxSize()
		}
	}

	return tr
}

// WithTCPParams adds TCP test parameters to the TestRequest
func (tr *TestRequest) WithTCPParams(params TCPTestParams) *TestRequest {
	tr.TestType = TCPTest
	tr.Size = params.Size
	tr.PayloadSize = params.PayloadSize
	tr.Parallel = params.Parallel
	tr.Duration = params.Duration
	tr.BufferSize = params.BufferSize
	tr.UseFastOpen = params.UseFastOpen

	tr.NoFastOpen = tr.NoFastOpen || params.NoFastOpen
	tr.MTUHint = params.MTUHint

	tr.UseTLS = tr.UseTLS || params.UseTLS

	if params.OneWay {
		tr.OneWay = true
	}
	applyPlateauParams(tr, params.MinAutoRunSeconds, params.MaxTimeToPlateauSeconds, params.RunAfterPlateauSeconds)
	return tr
}

// WithUDPParams adds UDP test parameters to the TestRequest
func (tr *TestRequest) WithUDPParams(params UDPTestParams) *TestRequest {
	tr.TestType = UDPTest
	tr.Size = params.Size
	tr.PayloadSize = params.PayloadSize
	tr.Duration = params.Duration
	tr.Bandwidth = params.Bandwidth
	if params.MTU > 0 {
		tr.MTU = params.MTU
	}
	if params.OneWay {
		tr.OneWay = true
	}
	applyPlateauParams(tr, params.MinAutoRunSeconds, params.MaxTimeToPlateauSeconds, params.RunAfterPlateauSeconds)
	return tr
}

// DownloadDurationSeconds is the length of the download leg the client asks
// for: the full duration, or the auto-mode forced-plateau budget when one is
// configured, so --mode auto shortens both legs symmetrically (the download
// is server-timed and has no plateau detection of its own).
func (tr *TestRequest) DownloadDurationSeconds() int {
	if tr.TestMode == "auto" && tr.MaxTimeToPlateauSeconds > 0 {
		if d := tr.MaxTimeToPlateauSeconds + tr.RunAfterPlateauSeconds; d < tr.Duration {
			return d
		}
	}
	return tr.Duration
}

// applyPlateauParams overrides the config-derived auto-mode plateau
// tunables with a caller-supplied TCPTestParams/UDPTestParams value, field
// by field: TCPTestParams{} and UDPTestParams{} are still built as bare
// struct literals throughout the CLI and TUI, which leaves these three
// fields at their Go zero value, so a zero here means "not explicitly set"
// and the config-derived (possibly also zero, i.e. disabled) value stands.
func applyPlateauParams(tr *TestRequest, minAutoRun, maxTimeToPlateau, runAfterPlateau int) {
	if minAutoRun != 0 {
		tr.MinAutoRunSeconds = minAutoRun
	}
	if maxTimeToPlateau != 0 {
		tr.MaxTimeToPlateauSeconds = maxTimeToPlateau
	}
	if runAfterPlateau != 0 {
		tr.RunAfterPlateauSeconds = runAfterPlateau
	}
}

// WithQUICParams adds QUIC test parameters to the TestRequest
func (tr *TestRequest) WithQUICParams(params QUICTestParams) *TestRequest {
	tr.TestType = QUICTest
	tr.Size = params.Size
	tr.MTU = params.MTU
	tr.Duration = params.Duration
	if params.OneWay {
		tr.OneWay = true
	}
	return tr
}

// WithMPQUICParams adds MP-QUIC test parameters to the TestRequest. The
// MP-QUIC test takes the QUIC test's parameters; its own settings travel in
// TestRequest.MPQUIC.
func (tr *TestRequest) WithMPQUICParams(params QUICTestParams) *TestRequest {
	tr.WithQUICParams(params)
	tr.TestType = MPQUICTest
	return tr
}

// WithDNSParams adds DNS test parameters to the TestRequest
func (tr *TestRequest) WithDNSParams(params DNSTestParams) *TestRequest {
	tr.TestType = DNSTest
	tr.Queries = params.Queries
	tr.Serial = params.Serial
	tr.Parallel = params.Parallel
	tr.RecordType = params.RecordType
	tr.RecordName = params.RecordName
	return tr
}

// WithHTTPParams adds HTTP test parameters to the TestRequest
func (tr *TestRequest) WithHTTPParams(params HTTPTestParams) *TestRequest {
	tr.TestType = HTTPTest
	tr.Method = params.Method
	tr.URL = params.URL
	tr.Payload = params.Payload
	tr.PayloadFile = params.PayloadFile
	tr.Queries = params.Queries
	tr.Serial = params.Serial
	tr.Parallel = params.Parallel
	return tr
}

// WithBufferbloatParams adds Bufferbloat test parameters to the TestRequest
func (tr *TestRequest) WithBufferbloatParams(params BufferbloatTestParams) *TestRequest {
	tr.TestType = BufferbloatTest
	tr.Duration = params.Duration
	tr.BaselineProbeHz = params.BaselineProbeHz
	tr.LoadBandwidth = params.LoadBandwidth
	tr.LoadPacketSize = params.LoadPacketSize
	tr.ProtoTest = params.ProtoTest
	tr.ProtoLoad = params.ProtoLoad
	tr.EnablePCAP = params.EnablePCAP
	tr.Uplink = params.Uplink
	tr.Downlink = params.Downlink
	tr.MTU = params.MTU
	tr.UseTLS = params.UseTLS
	tr.TLSCertFile = params.TLSCertFile
	tr.TLSKeyFile = params.TLSKeyFile
	tr.TLSVerifyCert = params.TLSVerifyCert
	tr.TLSSessionResume = params.TLSSessionResume
	return tr
}

// WithQoSParams adds QoS test parameters to the TestRequest
func (tr *TestRequest) WithQoSParams(params QoSTestParams) *TestRequest {
	tr.TestType = QoSTest
	tr.Mode = params.Mode
	tr.DSCP = params.DSCP
	tr.Duration = params.Duration
	tr.Bandwidth = params.Bandwidth
	tr.NumDSCPPackets = params.NumDSCPPackets
	tr.AllDSCP = params.AllDSCP
	return tr
}

// WithMSSClampParams adds MSS Clamp test parameters to the TestRequest
func (tr *TestRequest) WithMSSClampParams(params MSSClampTestParams) *TestRequest {
	tr.TestType = MSSClampTest
	tr.OriginalMSS = params.OriginalMSS
	tr.MaxTTL = params.MaxTTL
	return tr
}

// WithTestTypes sets multiple test types to be executed
func (tr *TestRequest) WithTestTypes(testTypes ...TestType) *TestRequest {
	tr.TestTypes = testTypes
	return tr
}

// HasTestType checks if a specific test type is included in the request
func (tr *TestRequest) HasTestType(testType TestType) bool {
	if len(tr.TestTypes) == 0 {
		return tr.TestType == testType
	}
	for _, t := range tr.TestTypes {
		if t == testType {
			return true
		}
	}
	return false
}

// GetTestTypes returns all test types to be executed
func (tr *TestRequest) GetTestTypes() []TestType {
	if len(tr.TestTypes) > 0 {
		return tr.TestTypes
	}
	if tr.TestType != "" {
		return []TestType{tr.TestType}
	}
	return nil
}

// ForTestType creates a copy of the TestRequest configured for a specific test type
func (tr *TestRequest) ForTestType(testType TestType) *TestRequest {
	copy := *tr
	copy.TestType = testType
	copy.TestTypes = nil
	return &copy
}

// MultiTestResults holds results from multiple test executions
type MultiTestResults struct {
	ServerAddress string                  `json:"server_address"`
	StartTime     time.Time               `json:"start_time"`
	EndTime       time.Time               `json:"end_time"`
	Results       map[TestType]TestResult `json:"results"`
	// Errors holds the failure message per test type. It is a string map:
	// a map of error values serialised every error as "{}" and lost the
	// message in API responses.
	Errors map[TestType]string `json:"errors"`
	// Problems and Investigations mirror TestSummary's: a separate list,
	// so an investigation result never collides with a test of the same
	// type in Results.
	Problems       []DetectedProblem `json:"problems,omitempty"`
	Investigations []TestResult      `json:"investigations,omitempty"`
}
