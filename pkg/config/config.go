// Package config loads and validates measurement settings.
package config

import (
	"fmt"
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

	JSONOutput bool `json:"json"`
	Verbose    bool `json:"verbose"`
}

// NewConfig loads and initializes measurement settings.
func NewConfig() (*Config, error) {
	cfg := &Config{}
	if err := cfg.load(os.Args[1:]); err != nil {
		return nil, err
	}
	if cfg.Duration < 1 || cfg.Parallel < 1 || cfg.ServerPort < 1 || cfg.ServerPort > 65535 || cfg.ClientPort < 1 || cfg.ClientPort > 65535 {
		return nil, fmt.Errorf("duration, parallelism and ports must be positive and ports <= 65535")
	}
	return cfg, nil
}
