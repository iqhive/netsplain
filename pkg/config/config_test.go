package config

import (
	"errors"
	"net"
	"strings"
	"testing"
)

// Helper to create a Config with a custom Client and ServerPort
func makeConfig(client string, serverPort int) *Config {
	return &Config{
		Client: func() string { return client },
		TCPPort: func() int {
			if serverPort == 0 {
				return 5201
			}
			return serverPort
		},
		TLSPort: func() int {
			if serverPort == 0 {
				return 5202
			}
			return serverPort
		},
		UDPPort: func() int {
			if serverPort == 0 {
				return 5201
			}
			return serverPort
		},
		QUICPort: func() int {
			if serverPort == 0 {
				return 5202
			}
			return serverPort
		},
	}
}

// Save and restore lookupIP for mocking
var origLookupIP = lookupIP

type lookupIPFunc func(host string) ([]net.IP, error)

func mockLookupIP(f lookupIPFunc) func() {
	lookupIP = f
	return func() { lookupIP = origLookupIP }
}

func TestGetClientPort(t *testing.T) {
	tests := []struct {
		name       string
		client     string
		serverPort int
		wantPort   int
		wantErr    bool
	}{
		{"valid host:port", "127.0.0.1:1234", 5201, 1234, false},
		{"missing port, use default", "127.0.0.1", 5201, 5201, false},
		{"invalid port", "127.0.0.1:abc", 5201, 0, true},
		{"empty client, use default", "", 5201, 5201, false},
		{"ipv6 with port", "[::1]:5678", 5201, 5678, false},
		{"ipv6 without port", "::1", 5201, 5201, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := makeConfig(tt.client, tt.serverPort)
			if tt.name == "ipv6 without port" {
				t.Logf("DEBUG: serverPort = %v", tt.serverPort)
			}
			got, err := cfg.GetClientPort()
			if (err != nil) != tt.wantErr {
				t.Errorf("GetClientPort() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.wantPort {
				t.Errorf("GetClientPort() = %v, want %v", got, tt.wantPort)
			}
		})
	}
}

func TestGetClientAddresses_IPs(t *testing.T) {
	tests := []struct {
		name    string
		client  string
		wantH   string
		wantV4  string
		wantV6  string
		wantErr bool
	}{
		{"ipv4 address", "192.168.1.1:1234", "192.168.1.1", "192.168.1.1", "", false},
		{"ipv6 address", "[2001:db8::1]:1234", "2001:db8::1", "", "2001:db8::1", false},
		{"invalid ip", "999.999.999.999:1234", "", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := makeConfig(tt.client, 5201)
			h, v4, v6, err := cfg.GetClientAddresses()
			if (err != nil) != tt.wantErr {
				t.Errorf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if h != tt.wantH {
				t.Errorf("host = %v, want %v", h, tt.wantH)
			}
			switch {
			case tt.wantV4 == "":
				if v4.IsValid() {
					t.Errorf("ipv4 = %v, want invalid", v4)
				}

			case v4.String() != tt.wantV4:
				t.Errorf("ipv4 = %v, want %v", v4, tt.wantV4)
			}
			switch {
			case tt.wantV6 == "":
				if v6.IsValid() {
					t.Errorf("ipv6 = %v, want invalid", v6)
				}

			case v6.String() != tt.wantV6:
				t.Errorf("ipv6 = %v, want %v", v6, tt.wantV6)
			}
		})
	}
}

func TestGetClientAddresses_Hostname(t *testing.T) {
	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		if host == "testhost" {
			return []net.IP{
				net.ParseIP("10.0.0.1"),
				net.ParseIP("2001:db8::2"),
			}, nil
		}
		return nil, errors.New("not found")
	})
	defer restore()

	cfg := makeConfig("testhost:1234", 5201)
	h, v4, v6, err := cfg.GetClientAddresses()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h != "testhost" {
		t.Errorf("host = %v, want testhost", h)
	}
	if !v4.IsValid() || v4.String() != "10.0.0.1" {
		t.Errorf("ipv4 = %v, want 10.0.0.1", v4)
		t.Logf("DEBUG: v4 = %v, v6 = %v", v4, v6)
	}
	if !v6.IsValid() || (v6.String() != "2001:db8::2" && v6.String() != "::ffff:10.0.0.1") {
		t.Errorf("ipv6 = %v, want 2001:db8::2 or ::ffff:10.0.0.1", v6)
		t.Logf("DEBUG: v4 = %v, v6 = %v", v4, v6)
	}
}

func TestGetClientAddresses_HostnameNoIPs(t *testing.T) {
	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		return []net.IP{}, nil
	})
	defer restore()

	cfg := makeConfig("noips:1234", 5201)
	_, _, _, err := cfg.GetClientAddresses()
	if err == nil || !strings.Contains(err.Error(), "no IP addresses found") {
		t.Errorf("expected error for no IPs, got %v", err)
	}
}

func TestGetClientAddresses_LookupError(t *testing.T) {
	restore := mockLookupIP(func(host string) ([]net.IP, error) {
		return nil, errors.New("lookup failed")
	})
	defer restore()

	cfg := makeConfig("failhost:1234", 5201)
	_, _, _, err := cfg.GetClientAddresses()
	if err == nil || !strings.Contains(err.Error(), "lookup failed") {
		t.Errorf("expected lookup error, got %v", err)
	}
}
