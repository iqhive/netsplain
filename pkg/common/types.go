package common

import (
	"time"
)

// TestType identifies a measurement protocol or operation.
type TestType string

const (
	TCPTest         TestType = "tcp"
	TCPFastOpenTest TestType = "tcp_fastopen"
	TLSFastOpenTest TestType = "tls_fastopen"
	UDPTest         TestType = "udp"
	MTUTest         TestType = "mtu"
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
	DNSTest  TestType = "dns"
	HTTPTest TestType = "http"
	QoSTest  TestType = "qos"
)

// TestResult records the observations from one measurement.
type TestResult struct {
	Type          TestType  `json:"type"`
	Size          TestSize  `json:"size"`
	Parallel      int       `json:"parallel"`
	StartTime     time.Time `json:"start_time"`
	EndTime       time.Time `json:"end_time"`
	Duration      float64   `json:"duration_seconds"`
	BytesSent     int64     `json:"bytes_sent"`
	BytesReceived int64     `json:"bytes_received"`

	MinThroughput    float64 `json:"min_throughput_mbps"`
	MeanThroughput   float64 `json:"mean_throughput_mbps"`
	MedianThroughput float64 `json:"median_throughput_mbps"`
	MaxThroughput    float64 `json:"max_throughput_mbps"`

	MinLatency    float64 `json:"min_latency_ms,omitempty"`
	MeanLatency   float64 `json:"mean_latency_ms,omitempty"`
	MedianLatency float64 `json:"median_latency_ms,omitempty"`
	MaxLatency    float64 `json:"max_latency_ms,omitempty"`

	MinJitter    float64 `json:"min_jitter_ms,omitempty"`
	MeanJitter   float64 `json:"mean_jitter_ms,omitempty"`
	MedianJitter float64 `json:"median_jitter_ms,omitempty"`
	MaxJitter    float64 `json:"max_jitter_ms,omitempty"`
	JitterP95    float64 `json:"jitter_p95_ms,omitempty"`
	JitterP99    float64 `json:"jitter_p99_ms,omitempty"`

	TimeToFirstByte float64 `json:"time_to_first_byte_ms,omitempty"`

	PacketsSent     int64   `json:"packets_sent,omitempty"`
	PacketsReceived int64   `json:"packets_received,omitempty"`
	PacketLoss      float64 `json:"packet_loss_percent,omitempty"`
	Corrupted       int64   `json:"corrupted_packets,omitempty"`

	MTU int `json:"mtu,omitempty"`

	DNSLookupTime    float64 `json:"dns_lookup_time_ms,omitempty"`
	TCPConnectTime   float64 `json:"tcp_connect_time_ms,omitempty"`
	TLSHandshakeTime float64 `json:"tls_handshake_time_ms,omitempty"`
	HTTPStatusCode   int     `json:"http_status_code,omitempty"`
	ResponseSize     int64   `json:"response_size_bytes,omitempty"`
	RequestSize      int64   `json:"request_size_bytes,omitempty"`

	FastOpenSuccessful bool  `json:"fast_open_successful,omitempty"`
	FastOpenDataSent   int64 `json:"fast_open_data_sent,omitempty"`
	MTUHint            int   `json:"mtu_hint,omitempty"`

	DSCPSent     int                    `json:"dscp_sent,omitempty"`
	DSCPReceived int                    `json:"dscp_received,omitempty"`
	DSCPRemarked bool                   `json:"dscp_remarked,omitempty"`
	QoSResults   map[string]interface{} `json:"qos_results,omitempty"`

	IntervalMetrics []IntervalMetric `json:"interval_metrics,omitempty"`
}

type IntervalMetric struct {
	Timestamp   time.Time `json:"timestamp"`
	Throughput  float64   `json:"throughput_mbps"`
	Latency     float64   `json:"latency_ms,omitempty"`
	Jitter      float64   `json:"jitter_ms,omitempty"`
	PacketsSent int64     `json:"packets_sent"`
	BytesSent   int64     `json:"bytes_sent"`
}

type TCPTestParams struct {
	Size        TestSize `json:"size"`
	Parallel    int      `json:"parallel"`
	Duration    int      `json:"duration"`
	BufferSize  int      `json:"buffer_size"`
	UseFastOpen bool     `json:"use_fast_open,omitempty"`
	MTUHint     int      `json:"mtu_hint,omitempty"`
}

type UDPTestParams struct {
	Size      TestSize `json:"size"`
	Duration  int      `json:"duration"`
	Bandwidth int      `json:"bandwidth"`
}

type QUICTestParams struct {
	Size     TestSize `json:"size"`
	Duration int      `json:"duration"`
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

type QoSTestParams struct {
	Mode      string `json:"mode"`
	DSCP      int    `json:"dscp"`
	Duration  int    `json:"duration"`
	Bandwidth int    `json:"bandwidth"`
}

type TestProgress struct {
	TestType    TestType `json:"test_type"`
	TestSize    TestSize `json:"test_size"`
	Progress    float64  `json:"progress"`
	ElapsedTime float64  `json:"elapsed_time"`
	CurrentRate float64  `json:"current_rate_mbps"`
	PacketsSent int64    `json:"packets_sent"`
	BytesSent   int64    `json:"bytes_sent"`
	Status      string   `json:"status"`
}

type ProgressCallback func(progress TestProgress)

// TestSummary collects the results of a measurement run.
type TestSummary struct {
	ServerAddress  string       `json:"server_address"`
	ServerTCPPort  int          `json:"server_tcp_port"`
	ServerUDPPort  int          `json:"server_udp_port"`
	ServerQUICPort int          `json:"server_quic_port"`
	ClientAddress  string       `json:"client_address"`
	StartTime      time.Time    `json:"start_time"`
	EndTime        time.Time    `json:"end_time"`
	Results        []TestResult `json:"results"`
}
