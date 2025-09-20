//go:build windows

package pcap

import (
	"testing"
)

func TestGenerateAutoFilter(t *testing.T) {
	tests := []struct {
		name         string
		tcpPort      int
		udpPort      int
		quicPort     int
		serverAddr   string
		enabledTests []string
		expected     string
	}{
		{
			name:         "TCP only",
			tcpPort:      5001,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"tcp"},
			expected:     "tcp port 5001",
		},
		{
			name:         "UDP only",
			tcpPort:      0,
			udpPort:      5002,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"udp"},
			expected:     "udp port 5002",
		},
		{
			name:         "QUIC only",
			tcpPort:      0,
			udpPort:      0,
			quicPort:     5003,
			serverAddr:   "",
			enabledTests: []string{"quic"},
			expected:     "udp port 5003",
		},
		{
			name:         "TCP and UDP",
			tcpPort:      5001,
			udpPort:      5002,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"tcp", "udp"},
			expected:     "tcp port 5001 or udp port 5002",
		},
		{
			name:         "With server address",
			tcpPort:      5001,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "192.168.1.1",
			enabledTests: []string{"tcp"},
			expected:     "(tcp port 5001) and (host 192.168.1.1)",
		},
		{
			name:         "No enabled tests",
			tcpPort:      0,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{},
			expected:     "tcp or udp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GenerateAutoFilter(tt.tcpPort, tt.udpPort, tt.quicPort, tt.serverAddr, tt.enabledTests)
			if result != tt.expected {
				t.Errorf("GenerateAutoFilter() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestDefaultConfig(t *testing.T) {
	config := CaptureConfig{
		OutputFile: "C:\\temp\\test_default.pcap",
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	if pc.config.RingBufferSize != 10000 {
		t.Errorf("Expected default RingBufferSize 10000, got %d", pc.config.RingBufferSize)
	}

	expectedMaxSize := int64(100 * 1024 * 1024)
	if pc.config.MaxFileSize != expectedMaxSize {
		t.Errorf("Expected default MaxFileSize %d, got %d", expectedMaxSize, pc.config.MaxFileSize)
	}
}
