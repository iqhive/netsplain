//go:build windows

package client

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// Winsock option numbers (ws2ipdef.h) that x/sys/windows does not export.
const (
	ipDontFragment = 14
	ipv6DontFrag   = 14
)

// setDontFragment sets the Don't-Fragment flag on the probe socket so that a
// datagram larger than the path MTU is rejected or dropped instead of being
// fragmented locally.
func setDontFragment(conn *net.UDPConn, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}

	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		switch {
		case network == "udp6":
			setErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6DontFrag, 1)

		default:
			setErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipDontFragment, 1)
		}
	})
	if err != nil {
		return fmt.Errorf("failed to control raw connection: %w", err)
	}
	if setErr != nil {
		return fmt.Errorf("failed to set Don't-Fragment: %w", setErr)
	}
	return nil
}

// hostMaxUDPDatagram is 0: this platform sends UDP datagrams up to the
// IP maximum, so only the path limits MTU discovery.
func hostMaxUDPDatagram() int { return 0 }
