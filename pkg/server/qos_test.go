package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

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
		startTime:        time.Now(),
		bytesReceived:    1000000,
		packetsReceived:  1000,
		packetsLost:      0,
		packetsReordered: 0,
		payloadCorrupted: 0,
		isQoSTest:        true,
		dscpSent:         46,
		dscpReceived:     46,
	}

	result := common.TestResult{
		Type:             common.QoSTest,
		StartTime:        session.startTime,
		EndTime:          time.Now(),
		Duration:         5.0,
		BytesReceived:    session.bytesReceived,
		PacketsReceived:  session.packetsReceived,
		PacketsLost:      session.packetsLost,
		PacketsReordered: session.packetsReordered,
		PayloadCorrupted: session.payloadCorrupted,
		DSCPSent:         session.dscpSent,
		DSCPReceived:     session.dscpReceived,
		DSCPRemarked:     (session.dscpSent != session.dscpReceived),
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
	for _, dscp := range common.MajorDSCPValues {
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
	startTime        time.Time
	bytesReceived    int64
	packetsReceived  int64
	packetsLost      int64
	packetsReordered int64
	payloadCorrupted int64
	isQoSTest        bool
	dscpReceived     int
	dscpSent         int
}
