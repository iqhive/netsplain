//go:build darwin || freebsd

package client

import (
	"encoding/binary"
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

// hostMaxUDPDatagram is the largest UDP payload this host sends
// (net.inet.udp.maxdgram, 9216 by default); a larger send fails with
// EMSGSIZE, the same error as a datagram over the path MTU with
// Don't-Fragment set. 0 when it cannot be read.
func hostMaxUDPDatagram() int {
	// An int on macOS, a u_long on FreeBSD: eight bytes on a 64-bit kernel.
	v, err := unix.SysctlRaw("net.inet.udp.maxdgram")
	switch {
	case err != nil:
		return 0
	case len(v) == 4:
		return int(binary.NativeEndian.Uint32(v))
	case len(v) == 8:
		return int(binary.NativeEndian.Uint64(v))
	}
	return 0
}
