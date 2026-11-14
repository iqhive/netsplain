//go:build !linux && !darwin && !freebsd && !windows

package client

import "net"

// setDontFragment is unavailable on this platform; MTU discovery reports
// errDontFragmentUnsupported rather than a fabricated path MTU.
func setDontFragment(conn *net.UDPConn, network string) error {
	return errDontFragmentUnsupported
}

// hostMaxUDPDatagram is 0: this platform sends UDP datagrams up to the
// IP maximum, so only the path limits MTU discovery.
func hostMaxUDPDatagram() int { return 0 }
