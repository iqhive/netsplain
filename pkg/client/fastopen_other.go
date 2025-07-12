//go:build !linux && !windows

package client

import (
	"net"
)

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
