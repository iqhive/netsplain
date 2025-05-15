// Package config loads and validates measurement settings.
package config

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// lookupIP is a package-level variable to allow mocking in tests.
var lookupIP = net.LookupIP

// Config holds the measurement options consumed by the application.
type Config struct {
	ServerMode    bool   `json:"server"`
	ServerAddress string `json:"server_address"`
	ServerPort    int    `json:"server_port"`

	Client   string `json:"client"`
	Duration int    `json:"duration"`
	Parallel int    `json:"parallel"`

	TCPTest       bool `json:"tcp"`
	TCPBufferSize int  `json:"tcp_buffer"`

	UDPTest       bool `json:"udp"`
	UDPPacketSize int  `json:"udp_packet"`
	UDPBandwidth  int  `json:"udp_bandwidth"`

	QUICTest bool `json:"quic"`

	ExportResults string `json:"export_results"`

	MTUDiscovery bool `json:"mtu_discovery"`

	UseTLS      bool   `json:"use_tls"`
	TLSCertFile string `json:"tls_cert"`
	TLSKeyFile  string `json:"tls_key"`

	UseIPv6 bool `json:"use_ipv6"`

	JSONOutput bool `json:"json"`
	Verbose    bool `json:"verbose"`
}

func parseHostPort(s string, defaultPort int) (string, int, error) {
	if strings.HasPrefix(s, "[") {
		// A bracketed IPv6 literal can include a port after the closing bracket.
		switch i := strings.LastIndex(s, "]:"); {
		case i != -1:
			host := s[1:i]
			portStr := s[i+2:]
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return "", 0, err
			}
			return host, port, nil

		case strings.HasSuffix(s, "]"):
			return s[1 : len(s)-1], defaultPort, nil
		}
	}

	if ip := net.ParseIP(s); ip != nil {
		return s, defaultPort, nil
	}
	if i := strings.LastIndex(s, ":"); i != -1 && !strings.Contains(s[i+1:], ":") {
		host := s[:i]
		portStr := s[i+1:]
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, err
		}
		return host, port, nil
	}
	return s, defaultPort, nil
}

// GetClientAddresses resolves the configured client target and returns the host and one address per available IP family.
func (c *Config) GetClientAddresses() (string, netip.Addr, netip.Addr, error) {
	return c.getAddresses(c.Client)
}

func (c *Config) getAddresses(addr string) (string, netip.Addr, netip.Addr, error) {
	host, _, err := parseHostPort(addr, c.ServerPort)
	if err != nil {
		log.Printf("GetClientAddresses parseHostPort(%s): %v", addr, err)
		return "", netip.Addr{}, netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Is4() {
			return host, ip, netip.Addr{}, nil
		}
		if ip.Is6() {
			return host, netip.Addr{}, ip, nil
		}
		return "", netip.Addr{}, netip.Addr{}, fmt.Errorf("invalid IP address %s", host)
	}

	if net.ParseIP(host) != nil {
		log.Printf("GetClientAddresses ParseAddr: %v", err)
	}

	ips, err := lookupIP(host)
	if err != nil {
		return "", netip.Addr{}, netip.Addr{}, err
	}
	if len(ips) == 0 {
		return "", netip.Addr{}, netip.Addr{}, fmt.Errorf("no IP addresses found for hostname %s", host)
	}
	var ipv4 netip.Addr
	var ipv6 netip.Addr
	for _, ipnet := range ips {
		addr, ok := netip.AddrFromSlice(ipnet)
		if !ok {
			continue
		}
		switch {
		case addr.Is4() && !ipv4.IsValid():
			ipv4 = addr

		case addr.Is6() && !ipv6.IsValid():

			switch {
			case addr.Is4In6() && !ipv4.IsValid():
				// Keep IPv4-mapped answers with the other IPv4 candidates.
				ipv4 = addr.Unmap()

			default:
				ipv6 = addr
			}
		}
	}
	switch {
	case ipv4.IsValid() && ipv6.IsValid():
		return host, ipv4, ipv6, nil
	case ipv4.IsValid():
		return host, ipv4, netip.Addr{}, nil
	case ipv6.IsValid():
		return host, netip.Addr{}, ipv6, nil
	}
	return "", netip.Addr{}, netip.Addr{}, fmt.Errorf("no valid IP addresses found for hostname %s", host)
}

// GetClientPort returns the port in the client target, using the configured server port when the target omits it.
func (c *Config) GetClientPort() (int, error) {
	_, port, err := parseHostPort(c.Client, c.ServerPort)
	if err != nil {
		log.Printf("GetClientPort parseHostPort(%s): %v", c.Client, err)
		return 0, err
	}
	return port, nil
}

// NewConfig loads and initializes measurement settings.
func NewConfig() (*Config, error) {
	c := &Config{}
	if err := c.load(os.Args[1:]); err != nil {
		return nil, err
	}
	return c, nil
}
