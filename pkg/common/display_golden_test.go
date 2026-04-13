package common

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func oneWayTCPFixture() []TestResult {
	start := time.Date(2020, 1, 1, 12, 0, 0, 0, time.UTC)
	return []TestResult{
		{
			Type: TCPTest, Direction: DirectionUpload, Size: SmallTest, Parallel: 1, RequestSize: 1024,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 10.02,
			BytesSent: 12345678, BytesReceived: 12345678,
			MinThroughput: 9.1, MeanThroughput: 9.86, MedianThroughput: 9.9, MaxThroughput: 10.4,
			TimeToFirstByte: 0.52, TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true,
			TCPTotalRetransmissions: 1, TCPRetransmissions: 1, TCPRetransmitMethod: "tcp_info_linux",
			IntervalMetrics: []IntervalMetric{{Timestamp: start.Add(time.Second), Throughput: 9.5, BytesSent: 1187500, PacketsSent: 1160}},
			ECNECT0:         3, DSCPHistogram: map[int]uint64{0: 10, 46: 2},
		},
		{
			Type: TCPTest, Direction: DirectionUpload, Size: MediumTest, Parallel: 1, RequestSize: 65536,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 9.97,
			BytesSent: 456789012, BytesReceived: 456789012,
			MinThroughput: 360.4, MeanThroughput: 366.5, MedianThroughput: 366.9, MaxThroughput: 371.2,
			TimeToFirstByte: 0.47, TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true,
			TCPRetransmitMethod: "tcp_info_linux",
		},
		{
			Type: TCPTest, Direction: DirectionUpload, Size: LargeTest, Parallel: 1, RequestSize: 10485760,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 9.8,
			BytesSent: 1157627904, BytesReceived: 1157627904,
			MinThroughput: 941.2, MeanThroughput: 943.0, MedianThroughput: 943.1, MaxThroughput: 945.7,
			TimeToFirstByte: 0.41, TCPSendBufferKB: 2560, TCPSendBufferIsOSDefault: true,
			TCPTotalRetransmissions: 2, TCPRetransmissions: 2, TCPRetransmitMethod: "tcp_info_linux",
			IntervalMetrics: []IntervalMetric{
				{Timestamp: start.Add(time.Second), Throughput: 942.0, BytesSent: 117760000, PacketsSent: 11},
				{Timestamp: start.Add(2 * time.Second), Throughput: 944.0, BytesSent: 118000000, PacketsSent: 11},
			},
		},
	}
}

func oneWayUDPFixture() []TestResult {
	start := time.Date(2020, 1, 1, 12, 0, 0, 0, time.UTC)
	return []TestResult{
		{
			Type: UDPTest, Direction: DirectionUpload, Size: SmallTest, Parallel: 1, RequestSize: 512,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 10.0,
			BytesSent: 12500000, BytesReceived: 12487500, PacketsSent: 24414, PacketsReceived: 24390,
			MinThroughput: 9.7, MeanThroughput: 9.99, MaxThroughput: 10.1, PacketLoss: 0.1,
			MinJitter: 0.02, MeanJitter: 0.11, MaxJitter: 0.9,
			IntervalMetrics: []IntervalMetric{{Timestamp: start.Add(time.Second), Throughput: 9.9, BytesSent: 1237500, PacketsSent: 2417}},
		},
		{
			Type: UDPTest, Direction: DirectionUpload, Size: LargeTest, Parallel: 1, RequestSize: 1400,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 10.0,
			BytesSent: 125000000, BytesReceived: 124000000, PacketsSent: 89285, PacketsReceived: 88571,
			MinThroughput: 98.1, MeanThroughput: 99.2, MaxThroughput: 100.0, PacketLoss: 0.8,
			MinJitter: 0.03, MeanJitter: 0.2, MaxJitter: 1.4, PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 1,
		},
	}
}

func oneWayQUICFixture() []TestResult {
	start := time.Date(2020, 1, 1, 12, 0, 0, 0, time.UTC)
	return []TestResult{
		{
			Type: QUICTest, Direction: DirectionUpload, Size: MediumTest, RequestSize: 65536,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 10.01,
			BytesSent: 400000000, BytesReceived: 400000000, PacketsSent: 6103, PacketsReceived: 6103,
			MinThroughput: 310.2, MeanThroughput: 319.7, MaxThroughput: 325.9,
			MinLatency: 0.3, MeanLatency: 0.8, MedianLatency: 0.7, MaxLatency: 4.2,
			MinJitter: 0.01, MeanJitter: 0.15, MaxJitter: 2.1,
			IntervalMetrics: []IntervalMetric{{Timestamp: start.Add(time.Second), Throughput: 318.0, BytesSent: 39750000, PacketsSent: 606}},
		},
		{
			Type: QUICTest, Direction: DirectionUpload, Size: LargeTest, RequestSize: 10485760,
			StartTime: start, EndTime: start.Add(10 * time.Second), Duration: 9.99,
			BytesSent: 1100000000, BytesReceived: 1100000000, PacketsSent: 16785, PacketsReceived: 16785,
			MinThroughput: 870.4, MeanThroughput: 880.9, MaxThroughput: 890.1,
			MinLatency: 0.4, MeanLatency: 1.1, MedianLatency: 0.9, MaxLatency: 6.5,
			MinJitter: 0.02, MeanJitter: 0.25, MaxJitter: 3.3,
		},
	}
}

// One-way tables omit direction labels and the bidirectional footer.
// Set NETSPLAIN_UPDATE_GOLDEN=1 to regenerate golden fixtures.
func TestDisplayOneWayIsByteIdenticalToGolden(t *testing.T) {
	cases := []struct {
		name   string
		file   string
		render func()
	}{
		{"tcp", "tcp_oneway_golden.txt", func() { PrintGroupedResults(GroupResultsByType(oneWayTCPFixture())) }},
		{"udp", "udp_oneway_golden.txt", func() { PrintGroupedResults(GroupResultsByType(oneWayUDPFixture())) }},
		{"quic", "quic_oneway_golden.txt", func() { PrintGroupedResults(GroupResultsByType(oneWayQUICFixture())) }},
		{"tcp enhanced", "tcp_oneway_enhanced_golden.txt", func() { PrintEnhancedResults(GroupResultsByType(oneWayTCPFixture())) }},
		{"udp enhanced", "udp_oneway_enhanced_golden.txt", func() { PrintEnhancedResults(GroupResultsByType(oneWayUDPFixture())) }},
		{"quic enhanced", "quic_oneway_enhanced_golden.txt", func() { PrintEnhancedResults(GroupResultsByType(oneWayQUICFixture())) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := captureStdoutOf(t, tc.render)
			path := filepath.Join("testdata", tc.file)
			if os.Getenv("NETSPLAIN_UPDATE_GOLDEN") != "" {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden: %v", err)
			}
			if string(want) != out {
				t.Errorf("one-way output differs from %s\n--- want ---\n%s\n--- got ---\n%s", path, want, out)
			}
			for _, forbidden := range []string{" Up (", " Down", "UPLOAD", "DOWNLOAD", directionsFooter} {
				if strings.Contains(out, forbidden) {
					t.Errorf("one-way output must not contain %q:\n%s", forbidden, out)
				}
			}
		})
	}
}
