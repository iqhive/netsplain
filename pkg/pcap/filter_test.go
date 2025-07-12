package pcap

import (
	"testing"
)

func TestGenerateAutoFilterTCPOnly(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterUDPOnly(t *testing.T) {
	result := GenerateAutoFilter(0, 5002, 0, "", []string{"udp"})
	expected := "udp port 5002"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterQUICOnly(t *testing.T) {
	result := GenerateAutoFilter(0, 0, 5003, "", []string{"quic"})
	expected := "udp port 5003"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterTCPAndUDP(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 0, "", []string{"tcp", "udp"})
	expected := "tcp port 5001 or udp port 5002"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterAllProtocols(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 5003, "", []string{"tcp", "udp", "quic"})
	expected := "tcp port 5001 or udp port 5002 or udp port 5003"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterWithServerAddress(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "192.168.1.1", []string{"tcp"})
	expected := "(tcp port 5001) and (host 192.168.1.1)"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterWithServerAddressMultipleProtocols(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 0, "10.0.0.1", []string{"tcp", "udp"})
	expected := "(tcp port 5001 or udp port 5002) and (host 10.0.0.1)"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterNoEnabledTests(t *testing.T) {
	result := GenerateAutoFilter(0, 0, 0, "", []string{})
	expected := "tcp or udp"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterTCPFastOpen(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "", []string{"tcp_fastopen"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterTLSFastOpen(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "", []string{"tls_fastopen"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterMixedTCPVariants(t *testing.T) {
	result := GenerateAutoFilter(5001, 5002, 0, "", []string{"tcp", "tcp_fastopen", "tls_fastopen", "udp"})
	expected := "tcp port 5001 or udp port 5002"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterIPv6Address(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "2001:db8::1", []string{"tcp"})
	expected := "(tcp port 5001) and (host 2001:db8::1)"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterInvalidAddress(t *testing.T) {
	result := GenerateAutoFilter(5001, 0, 0, "invalid-address", []string{"tcp"})
	expected := "tcp port 5001"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}

func TestGenerateAutoFilterZeroPorts(t *testing.T) {
	result := GenerateAutoFilter(0, 0, 0, "", []string{"tcp", "udp", "quic"})
	expected := "tcp or udp"
	if result != expected {
		t.Errorf("GenerateAutoFilter() = %v, expected %v", result, expected)
	}
}
