//go:build darwin || freebsd

package client

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// setDontFragment sets the Don't-Fragment flag on the probe socket so that a
// datagram larger than the path MTU is rejected (EMSGSIZE) or dropped with an
// ICMP "fragmentation needed" instead of being fragmented locally.
func setDontFragment(conn *net.UDPConn, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}

	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		switch {
		case network == "udp6":
			setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)

		default:
			setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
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
