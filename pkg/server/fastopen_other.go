//go:build !linux && !darwin && !freebsd && !windows

package server

import (
	"errors"
	"net"
)

// errFastOpenUnsupported is returned where the platform offers no TCP Fast
// Open listener option.
var errFastOpenUnsupported = errors.New("TCP Fast Open is not supported on this platform")

func enableTCPFastOpenListener(listener net.Listener) error {
	return errFastOpenUnsupported
}

func isTCPFastOpenSupported() bool {
	return false
}

func tcpFastOpenAccepted(conn net.Conn) (used bool, known bool) {
	return false, false
}
