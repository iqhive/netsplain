//go:build !linux

package pcap

import (
	"fmt"
	"net"
	"strings"
)

type LiveCapture struct {
	*PacketCapture
}

// AddObserver accepts an observer on platforms where live packet capture is unavailable.
func (lc *LiveCapture) AddObserver(_ any) {}

// NewLiveCapture initialises the capture buffer on platforms without a live capture backend.
func NewLiveCapture(config CaptureConfig) (*LiveCapture, error) {
	pc, err := NewPacketCapture(config)
	if err != nil {
		return nil, err
	}

	lc := &LiveCapture{
		PacketCapture: pc,
	}

	return lc, nil
}

// StartLiveCapture returns an error because this platform has no live capture backend.
func (lc *LiveCapture) StartLiveCapture() error {
	return fmt.Errorf("live packet capture not supported on this platform")
}

// StopLiveCapture closes the underlying packet capture.
func (lc *LiveCapture) StopLiveCapture() error {
	return lc.Stop()
}

func GenerateAutoFilter(tcpPort, udpPort, quicPort int, serverAddr string, enabledTests []string) string {
	var tcpFilter, udpFilter, quicFilter string

	for _, test := range enabledTests {
		switch test {
		case "tcp", "tcp_fastopen", "tls_fastopen":
			if tcpPort > 0 && tcpFilter == "" {
				tcpFilter = fmt.Sprintf("tcp port %d", tcpPort)
			}
		case "udp":
			if udpPort > 0 && udpFilter == "" {
				udpFilter = fmt.Sprintf("udp port %d", udpPort)
			}
		case "quic":
			if quicPort > 0 && quicFilter == "" {
				quicFilter = fmt.Sprintf("udp port %d", quicPort)
			}
		}
	}

	var filters []string
	if tcpFilter != "" {
		filters = append(filters, tcpFilter)
	}
	if udpFilter != "" {
		filters = append(filters, udpFilter)
	}
	if quicFilter != "" {
		filters = append(filters, quicFilter)
	}

	if serverAddr != "" {
		if ip := net.ParseIP(serverAddr); ip != nil {
			hostFilter := fmt.Sprintf("host %s", serverAddr)
			if len(filters) > 0 {
				return fmt.Sprintf("(%s) and (%s)", strings.Join(filters, " or "), hostFilter)
			}
			return hostFilter
		}
	}

	if len(filters) == 0 {
		return "tcp or udp"
	}

	return strings.Join(filters, " or ")
}
