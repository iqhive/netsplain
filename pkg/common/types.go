// Package common defines measurement results, options, and shared utilities.
package common

import (
	"time"
)

// TestType identifies a measurement protocol or operation.
type TestType string

const (
	TCPTest TestType = "tcp"
	UDPTest TestType = "udp"
	MTUTest TestType = "mtu"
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
}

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
