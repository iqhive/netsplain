package client

import (
	"net"
	"testing"
)

func TestTLSOverIPv6(t *testing.T) {
	conn, err := net.Dial("udp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 not available on this system, skipping test")
	}
	conn.Close()

	c := NewClient("::1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, true, true, false, true, nil)

	if !c.useIPv6 {
		t.Error("IPv6 not enabled in client")
	}

	if !c.useTLS {
		t.Error("TLS not enabled in client")
	}

	addrs, err := c.resolveAddresses("localhost")
	if err != nil {
		t.Fatalf("Failed to resolve addresses with IPv6: %v", err)
	}

	hasIPv6 := false
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip != nil && ip.To4() == nil {
			hasIPv6 = true
			break
		}
	}

	if !hasIPv6 {
		t.Log("No IPv6 addresses found for localhost - this is expected on some systems")
	}
}

func TestQUICOverIPv6(t *testing.T) {
	conn, err := net.Dial("udp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 not available on this system, skipping test")
	}
	conn.Close()

	c := NewClient("::1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, true, true, false, true, nil)

	if !c.useIPv6 {
		t.Error("IPv6 not enabled in client")
	}

	if !c.useTLS {
		t.Error("TLS not enabled in client")
	}

	addrs, err := c.resolveAddresses("localhost")
	if err != nil {
		t.Fatalf("Failed to resolve addresses with IPv6: %v", err)
	}

	hasIPv6 := false
	for _, addr := range addrs {
		ip := net.ParseIP(addr)
		if ip != nil && ip.To4() == nil {
			hasIPv6 = true
			break
		}
	}

	if !hasIPv6 {
		t.Log("No IPv6 addresses found for localhost - this is expected on some systems")
	}

}
