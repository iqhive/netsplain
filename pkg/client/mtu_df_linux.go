//go:build linux

package client

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// setDontFragment enables strict path-MTU discovery on the probe socket so
// that a datagram larger than the path MTU is rejected (EMSGSIZE) or
// dropped with an ICMP "fragmentation needed" instead of being fragmented
// locally. It is what makes an MTU probe measure anything at all.
func setDontFragment(conn *net.UDPConn, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}

	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		switch {
		case network == "udp6":
			setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)

		default:
			setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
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
