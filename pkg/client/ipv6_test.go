package client

import (
	"net"
	"testing"
)

func TestResolveAddresses(t *testing.T) {
	c := NewClient("localhost", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, true, false, true, nil)

	addresses, err := c.resolveAddresses("localhost")
	if err != nil {
		t.Fatalf("Failed to resolve localhost: %v", err)
	}

	if len(addresses) == 0 {
		t.Fatal("No addresses resolved for localhost")
	}

	var hasIPv4, hasIPv6 bool
	for _, addr := range addresses {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		switch {
		case ip.To4() != nil:
			hasIPv4 = true

		default:
			hasIPv6 = true
		}
	}

	if !hasIPv4 {
		t.Error("No IPv4 address found for localhost")
	}

	if !hasIPv6 {
		t.Log("No IPv6 address found for localhost - this is expected on some systems")
	}

	c = NewClient("localhost", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
	addresses, err = c.resolveAddresses("localhost")
	if err != nil {
		t.Fatalf("Failed to resolve localhost with IPv6 disabled: %v", err)
	}

	if len(addresses) != 1 || addresses[0] != "localhost" {
		t.Errorf("Expected ['localhost'] with IPv6 disabled, got %v", addresses)
	}

	c = NewClient("127.0.0.1", 5201, 5202, 5201, 5202, 53, "8.8.8.8", false, false, true, false, true, nil)
	addresses, err = c.resolveAddresses("127.0.0.1")
	if err != nil {
		t.Fatalf("Failed to resolve IP address: %v", err)
	}

	if len(addresses) != 1 || addresses[0] != "127.0.0.1" {
		t.Errorf("Expected ['127.0.0.1'] for IP address, got %v", addresses)
	}
}
