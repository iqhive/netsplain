//go:build !cgo

package pcap

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

func generateAutoFilterStandalone(tcpPort, udpPort, quicPort int, serverAddr string, enabledTests []string) string {
	filterMap := make(map[string]bool)

	for _, test := range enabledTests {
		switch test {
		case "tcp", "tcp_fastopen", "tls_fastopen":
			if tcpPort > 0 {
				filterMap[fmt.Sprintf("tcp port %d", tcpPort)] = true
			}
		case "udp":
			if udpPort > 0 {
				filterMap[fmt.Sprintf("udp port %d", udpPort)] = true
			}
		case "quic":
			if quicPort > 0 {
				filterMap[fmt.Sprintf("udp port %d", quicPort)] = true
			}
		}
	}

	var filters []string
	for filter := range filterMap {
		filters = append(filters, filter)
	}

	if len(filters) > 1 {
		var tcpFilters, udpFilters []string
		for _, filter := range filters {
			switch {
			case strings.HasPrefix(filter, "tcp"):
				tcpFilters = append(tcpFilters, filter)

			default:
				udpFilters = append(udpFilters, filter)
			}
		}
		filters = append(tcpFilters, udpFilters...)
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

func TestStandaloneGenerateAutoFilterTCPOnly(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 0, 0, "", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterUDPOnly(t *testing.T) {
	result := generateAutoFilterStandalone(0, 5002, 0, "", []string{"udp"})
	expected := "udp port 5002"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterQUICOnly(t *testing.T) {
	result := generateAutoFilterStandalone(0, 0, 5003, "", []string{"quic"})
	expected := "udp port 5003"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterTCPAndUDP(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 5002, 0, "", []string{"tcp", "udp"})
	expected := "tcp port 5001 or udp port 5002"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterAllProtocols(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 5002, 5003, "", []string{"tcp", "udp", "quic"})
	expected := "tcp port 5001 or udp port 5002 or udp port 5003"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterWithServerAddress(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 0, 0, "192.168.1.1", []string{"tcp"})
	expected := "(tcp port 5001) and (host 192.168.1.1)"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterWithServerAddressMultipleProtocols(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 5002, 0, "10.0.0.1", []string{"tcp", "udp"})
	expected := "(tcp port 5001 or udp port 5002) and (host 10.0.0.1)"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterNoEnabledTests(t *testing.T) {
	result := generateAutoFilterStandalone(0, 0, 0, "", []string{})
	expected := "tcp or udp"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterTCPFastOpen(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 0, 0, "", []string{"tcp_fastopen"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterTLSFastOpen(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 0, 0, "", []string{"tls_fastopen"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterMixedTCPVariants(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 5002, 0, "", []string{"tcp", "tcp_fastopen", "tls_fastopen", "udp"})
	expected := "tcp port 5001 or udp port 5002"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterIPv6Address(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 0, 0, "2001:db8::1", []string{"tcp"})
	expected := "(tcp port 5001) and (host 2001:db8::1)"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterInvalidAddress(t *testing.T) {
	result := generateAutoFilterStandalone(5001, 0, 0, "invalid-address", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}

func TestStandaloneGenerateAutoFilterZeroPorts(t *testing.T) {
	result := generateAutoFilterStandalone(0, 0, 0, "", []string{"tcp", "udp", "quic"})
	expected := "tcp or udp"
	if result != expected {
		t.Errorf("generateAutoFilterStandalone() = %v, expected %v", result, expected)
	}
}
