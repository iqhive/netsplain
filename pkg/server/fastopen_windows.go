//go:build windows

package server

import (
	"net"
)

func enableTCPFastOpenListener(listener net.Listener) error {
	return nil
}

func isTCPFastOpenSupported() bool {
	return false
}
