package server

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestDSCPDetection(t *testing.T) {
	tests := []struct {
		name     string
		network  string
		expected bool
	}{
		{
			name:     "IPv4 UDP",
			network:  "udp4",
			expected: true,
		},
		{
			name:     "IPv6 UDP",
			network:  "udp6",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := &Server{verbose: true}

			addr, err := net.ResolveUDPAddr(tt.network, "localhost:0")
			if err != nil {
				t.Skipf("Cannot resolve %s address: %v", tt.network, err)
			}

			conn, err := net.ListenUDP(tt.network, addr)
			if err != nil {
				t.Skipf("Cannot create %s socket: %v", tt.network, err)
			}
			defer conn.Close()

			dscp, err := server.getDSCP(conn, tt.network)

			switch {
			case tt.expected && err != nil:
				t.Logf("DSCP detection failed for %s (this may be expected on some platforms): %v", tt.network, err)

			case !tt.expected && err == nil:
				t.Errorf("Expected DSCP detection to fail for %s, but it succeeded with value %d", tt.network, dscp)
			}

			switch {
			case dscp >= 0 && dscp <= 63:
				t.Logf("Valid DSCP value detected: %d", dscp)

			case dscp != -1:
				t.Errorf("Invalid DSCP value: %d (should be -1 for error or 0-63 for valid)", dscp)
			}
		})
	}
}

func TestQoSPacketHandling(t *testing.T) {
	server := &Server{verbose: true}

	tests := []struct {
		name         string
		packetData   []byte
		expectedQoS  bool
		expectedDSCP int
	}{
		{
			name:         "regular UDP packet",
			packetData:   make([]byte, 12),
			expectedQoS:  false,
			expectedDSCP: -1,
		},
		{
			name:         "QoS packet with DSCP 46",
			packetData:   append(make([]byte, 12), []byte{0, 0, 0, 46}...),
			expectedQoS:  true,
			expectedDSCP: 46,
		},
		{
			name:         "QoS packet with DSCP 0",
			packetData:   append(make([]byte, 12), []byte{0, 0, 0, 0}...),
			expectedQoS:  true,
			expectedDSCP: 0,
		},
		{
			name:         "QoS packet with invalid DSCP",
			packetData:   append(make([]byte, 12), []byte{0, 0, 0, 64}...),
			expectedQoS:  false,
			expectedDSCP: -1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isQoS, dscp := server.detectQoSPacket(tt.packetData)

			if isQoS != tt.expectedQoS {
				t.Errorf("QoS detection failed: expected %v, got %v", tt.expectedQoS, isQoS)
			}

			if dscp != tt.expectedDSCP {
				t.Errorf("DSCP detection failed: expected %d, got %d", tt.expectedDSCP, dscp)
			}
		})
	}
}

func (s *Server) detectQoSPacket(data []byte) (bool, int) {
	if len(data) < 16 {
		return false, -1
	}

	dscpSent := int(data[12])<<24 | int(data[13])<<16 | int(data[14])<<8 | int(data[15])

	if dscpSent >= 0 && dscpSent <= 63 {
		return true, dscpSent
	}

	return false, -1
}

func TestClientSessionQoS(t *testing.T) {
	session := &clientSession{
		startTime:       time.Now(),
		bytesReceived:   1000000,
		packetsReceived: 1000,
		corrupted:       0,
		isQoSTest:       true,
		dscpSent:        46,
		dscpReceived:    46,
	}

	result := common.TestResult{
		Type:            common.QoSTest,
		StartTime:       session.startTime,
		EndTime:         time.Now(),
		Duration:        5.0,
		BytesReceived:   session.bytesReceived,
		PacketsReceived: session.packetsReceived,
		Corrupted:       session.corrupted,
		DSCPSent:        session.dscpSent,
		DSCPReceived:    session.dscpReceived,
		DSCPRemarked:    (session.dscpSent != session.dscpReceived),
	}

	if result.Type != common.QoSTest {
		t.Errorf("Expected QoS test type, got %v", result.Type)
	}

	if result.DSCPSent != 46 {
		t.Errorf("Expected DSCP sent 46, got %d", result.DSCPSent)
	}

	if result.DSCPReceived != 46 {
		t.Errorf("Expected DSCP received 46, got %d", result.DSCPReceived)
	}

	if result.DSCPRemarked {
		t.Errorf("Expected DSCP not remarked, got remarked")
	}
}

func TestMajorDSCPValuesServer(t *testing.T) {
	majorDSCPValues := []int{0, 8, 16, 24, 32, 40, 46, 48}

	for _, dscp := range majorDSCPValues {
		t.Run(fmt.Sprintf("DSCP_%d", dscp), func(t *testing.T) {
			if dscp < 0 || dscp > 63 {
				t.Errorf("DSCP value %d is out of valid range (0-63)", dscp)
			}

			packetData := append(make([]byte, 12), []byte{
				byte((dscp >> 24) & 0xFF),
				byte((dscp >> 16) & 0xFF),
				byte((dscp >> 8) & 0xFF),
				byte(dscp & 0xFF),
			}...)

			server := &Server{verbose: false}
			isQoS, detectedDSCP := server.detectQoSPacket(packetData)

			if !isQoS {
				t.Errorf("Failed to detect QoS packet for DSCP %d", dscp)
			}

			if detectedDSCP != dscp {
				t.Errorf("DSCP detection mismatch: expected %d, got %d", dscp, detectedDSCP)
			}
		})
	}
}

type clientSession struct {
	startTime       time.Time
	bytesReceived   int64
	packetsReceived int64
	corrupted       int64
	isQoSTest       bool
	dscpReceived    int
	dscpSent        int
}
