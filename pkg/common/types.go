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

	QUICEchoTest    TestType = "quic_echo"
	DNSTest         TestType = "dns"
	HTTPTest        TestType = "http"
	QoSTest         TestType = "qos"
	BufferbloatTest TestType = "bufferbloat"

	ProbeTest TestType = "probe"

	TFOInvestigation TestType = "tfo_investigation"
)

// QUICSinkMode is the QUIC session mode in which the server discards the
// raw stream (the bufferbloat load generator's session).
const QUICSinkMode = "sink"

// TestResult records the observations from one measurement.
type TestResult struct {
	Type TestType `json:"type"`

	Address string `json:"address,omitempty"`

	Direction Direction `json:"direction,omitempty"`

	Download *TestResult `json:"download,omitempty"`

	DownloadError string `json:"download_error,omitempty"`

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

	PacketsLost      int64   `json:"packets-lost,omitempty"`
	PacketsReordered int64   `json:"packets-reordered,omitempty"`
	PacketLoss       float64 `json:"packet-loss-percent,omitempty"`

	PayloadCorrupted int64 `json:"payload-corrupted-packets,omitempty"`

	TCPSendBufferKB          int  `json:"tcp-send-buffer-kb,omitempty"`
	TCPSendBufferIsOSDefault bool `json:"tcp-send-buffer-is-os-default,omitempty"`

	CongestionControl *CongestionControl `json:"congestion_control,omitempty"`
	// CapturePressure is set on a leg during which a packet capture, the
	// client's or the server's (one entry per side), may have limited the
	// throughput (see capture_pressure.go).
	CapturePressure []CapturePressure `json:"capture_pressure,omitempty"`

	MTU int `json:"mtu,omitempty"`

	DNSLookupTime    float64 `json:"dns_lookup_time_ms,omitempty"`
	TCPConnectTime   float64 `json:"tcp_connect_time_ms,omitempty"`
	TLSHandshakeTime float64 `json:"tls_handshake_time_ms,omitempty"`
	HTTPStatusCode   int     `json:"http_status_code,omitempty"`
	ResponseSize     int64   `json:"response_size_bytes,omitempty"`
	RequestSize      int64   `json:"request_size_bytes,omitempty"`

	FastOpenSuccessful bool `json:"fast_open_successful,omitempty"`

	FastOpenAttempted bool  `json:"fast_open_attempted,omitempty"`
	FastOpenDataSent  int64 `json:"fast_open_data_sent,omitempty"`

	FastOpenStreams        int `json:"fast_open_streams,omitempty"`
	FastOpenUsedStreams    int `json:"fast_open_used_streams,omitempty"`
	FastOpenStalledStreams int `json:"fast_open_stalled_streams,omitempty"`

	TCPStreams []TCPStreamDiag `json:"tcp_streams,omitempty"`

	ServerConn *ServerConnInfo `json:"server_conn,omitempty"`

	Investigation *InvestigationReport `json:"investigation,omitempty"`
	MTUHint       int                  `json:"mtu_hint,omitempty"`

	DSCPSent      int                    `json:"dscp_sent,omitempty"`
	DSCPReceived  int                    `json:"dscp_received,omitempty"`
	DSCPRemarked  bool                   `json:"dscp_remarked,omitempty"`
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

	AvgThroughputUplinkMbps   float64 `json:"avg_throughput_uplink_mbps,omitempty"`
	MaxThroughputUplinkMbps   float64 `json:"max_throughput_uplink_mbps,omitempty"`
	AvgThroughputDownlinkMbps float64 `json:"avg_throughput_downlink_mbps,omitempty"`
	MaxThroughputDownlinkMbps float64 `json:"max_throughput_downlink_mbps,omitempty"`

	BufferbloatMs       float64           `json:"bufferbloat_ms,omitempty"`
	SuitabilityUnloaded map[string]string `json:"suitability_unloaded,omitempty"`
	SuitabilityLoaded   map[string]string `json:"suitability_loaded,omitempty"`

	SuitabilityLoadedDownlink map[string]string `json:"suitability_loaded_downlink,omitempty"`
	SuitabilityLoadedUplink   map[string]string `json:"suitability_loaded_uplink,omitempty"`

	BBProtocolLoad    string `json:"bb_protocol_load,omitempty"`
	BBProtocolTest    string `json:"bb_protocol_test,omitempty"`
	BBThreadsUplink   int    `json:"bb_threads_uplink,omitempty"`
	BBThreadsDownlink int    `json:"bb_threads_downlink,omitempty"`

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
	ServerAddress  string       `json:"server_address"`
	ServerTCPPort  int          `json:"server_tcp_port"`
	ServerTLSPort  int          `json:"server_tls_port"`
	ServerUDPPort  int          `json:"server_udp_port"`
	ServerQUICPort int          `json:"server_quic_port"`
	ServerDNSPort  int          `json:"server_dns_port"`
	ClientAddress  string       `json:"client_address"`
	StartTime      time.Time    `json:"start_time"`
	EndTime        time.Time    `json:"end_time"`
	Results        []TestResult `json:"results"`

	Errors []string `json:"errors,omitempty"`

	Problems       []DetectedProblem `json:"problems,omitempty"`
	Investigations []TestResult      `json:"investigations,omitempty"`
}

type TestRequest struct {
	ServerAddr     string `json:"server_addr"`
	ServerTCPPort  int    `json:"server_tcp_port"`
	ServerTLSPort  int    `json:"server_tls_port"`
	ServerUDPPort  int    `json:"server_udp_port"`
	ServerQUICPort int    `json:"server_quic_port"`

	DNSServerIP   string `json:"dns_server_ip"`
	DNSServerPort int    `json:"server_dns_port"`

	Verbose          bool `json:"verbose"`
	UseTLS           bool `json:"use_tls"`
	UseIPv6          bool `json:"use_ipv6"`
	TLSVerifyCert    bool `json:"tls_verify_cert"`
	TLSSessionResume bool `json:"tls_session_resume"`

	MonitoringInterval int    `json:"monitoring_interval"`
	TestMode           string `json:"test_mode"`

	OneWay               bool   `json:"one_way"`
	AutoShortTermSeconds int    `json:"auto_short_term_seconds"`
	AutoLongTermSeconds  int    `json:"auto_long_term_seconds"`
	PCAPFilter           string `json:"pcap_filter"`
	PCAPBufferSize       int    `json:"pcap_buffer_size"`
	PCAPMaxSize          int64  `json:"pcap_max_size"`

	TestTypes   []TestType `json:"test_types"`
	TestType    TestType   `json:"test_type"`
	Size        TestSize   `json:"size"`
	PayloadSize int        `json:"payload_size"`
	Parallel    int        `json:"parallel"`
	Duration    int        `json:"duration"`
	BufferSize  int        `json:"buffer_size"`

	UseFastOpen bool `json:"use_fast_open"`

	NoFastOpen              bool `json:"no_fast_open,omitempty"`
	MTUHint                 int  `json:"mtu_hint"`
	MinAutoRunSeconds       int  `json:"min_auto_run_seconds"`
	MaxTimeToPlateauSeconds int  `json:"max_time_to_plateau_seconds"`
	RunAfterPlateauSeconds  int  `json:"run_after_plateau_seconds"`

	Bandwidth int `json:"bandwidth"`

	ImpairSpec string `json:"impair,omitempty"`

	MTU int `json:"mtu"`

	Queries    int    `json:"queries"`
	Serial     int    `json:"serial"`
	RecordType string `json:"record_type"`
	RecordName string `json:"record_name"`

	Method      string `json:"method"`
	URL         string `json:"url"`
	Payload     string `json:"payload"`
	PayloadFile string `json:"payload_file"`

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

	Mode           string `json:"mode"`
	DSCP           int    `json:"dscp"`
	NumDSCPPackets int    `json:"num_dscp_packets"`
	AllDSCP        bool   `json:"all_dscp,omitempty"`

	OriginalMSS int `json:"original_mss"`
	MaxTTL      int `json:"max_ttl"`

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
