// Package config loads and validates measurement settings.
package config

import (
	"os"
)

// Config holds the measurement options consumed by the application.
type Config struct {
	ServerMode    bool   `json:"server"`
	ServerAddress string `json:"server_address"`
	ServerPort    int    `json:"server_port"`

	ClientMode   bool   `json:"client"`
	ClientTarget string `json:"target"`
	ClientPort   int    `json:"port"`
	Duration     int    `json:"duration"`
	Parallel     int    `json:"parallel"`

	TCPTest       bool `json:"tcp"`
	TCPBufferSize int  `json:"tcp_buffer"`

	UDPTest       bool `json:"udp"`
	UDPPacketSize int  `json:"udp_packet"`
	UDPBandwidth  int  `json:"udp_bandwidth"`

	MTUDiscovery bool `json:"mtu_discovery"`

	UseTLS      bool   `json:"use_tls"`
	TLSCertFile string `json:"tls_cert"`
	TLSKeyFile  string `json:"tls_key"`

	UseIPv6 bool `json:"use_ipv6"`

	JSONOutput bool `json:"json"`
	Verbose    bool `json:"verbose"`
}

// NewConfig loads and initializes measurement settings.
func NewConfig() (*Config, error) {
	c := &Config{}
	if err := c.load(os.Args[1:]); err != nil {
		return nil, err
	}
	return c, nil
}
