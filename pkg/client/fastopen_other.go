//go:build !linux && !windows

package client

import (
	"net"
)

func enableTCPFastOpen(conn net.Conn) error {
	return nil
}

func getTCPInfo(conn net.Conn) (map[string]interface{}, error) {
	return nil, nil
}

func isTCPFastOpenSupported() bool {
	return false
}

func setupTCPFastOpenDialer(dialer *net.Dialer) *net.Dialer {
	if dialer == nil {
		return &net.Dialer{}
	}
	return dialer
}
