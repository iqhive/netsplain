//go:build !cgo

package pcap

import (
	"testing"
)

func generateAutoFilterStandalone(tcpPort, udpPort, quicPort int, serverAddr string, enabledTests []string) string {
	return GenerateAutoFilter(tcpPort, udpPort, quicPort, serverAddr, enabledTests)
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
