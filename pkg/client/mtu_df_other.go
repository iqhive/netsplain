//go:build !linux && !darwin && !freebsd && !windows

package client

import "net"

// setDontFragment is unavailable on this platform; MTU discovery reports
// errDontFragmentUnsupported rather than a fabricated path MTU.
func setDontFragment(conn *net.UDPConn, network string) error {
	return errDontFragmentUnsupported
}
