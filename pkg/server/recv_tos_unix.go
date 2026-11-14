//go:build !windows

package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"syscall"
)

// ipRecvTOSLinux is Linux's IP_RECVTOS (13). Received TOS control messages
// may use IP_TOS or type 13; both are accepted.
const ipRecvTOSLinux = 13

// enableRecvTOS enables per-packet reception of the IP TOS / IPv6 traffic
// class via ancillary data (cmsg), so each received datagram reports the
// wire DSCP its IP header carried. The options follow the socket's own
// family (getsockname), not the network hint:
//   - an IPv4 socket needs IP_RECVTOS (ipRecvTOSOption, numbered per
//     platform); macOS rejects the IPv6 option on it with EINVAL;
//   - an IPv6 socket needs IPV6_RECVTCLASS, and IP_RECVTOS as well where
//     the socket is dual-stack and the kernel reports IPv4 datagrams with
//     IPv4-shaped cmsgs (Linux); a failure of that second option is a
//     degradation for IPv4 peers only, not an error.
//
// It returns an error when the socket's own family option cannot be set.
// Callers treat that as non-fatal: the wire DSCP degrades to "unknown".
func (s *Server) enableRecvTOS(conn *net.UDPConn, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}

	var errs []error
	err = rawConn.Control(func(fd uintptr) {
		v6 := socketIsIPv6(int(fd), network)
		setV4 := func() error {
			if ipRecvTOSOption == 0 {
				return fmt.Errorf("ipv4: IP_RECVTOS is not known on %s", runtime.GOOS)
			}
			if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipRecvTOSOption, 1); err != nil {
				return fmt.Errorf("ipv4 (IPPROTO_IP, IP_RECVTOS %d): %w", ipRecvTOSOption, err)
			}
			return nil
		}
		if !v6 {
			if err := setV4(); err != nil {
				errs = append(errs, err)
			}
			return
		}
		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVTCLASS, 1); err != nil {
			errs = append(errs, fmt.Errorf("ipv6 (IPPROTO_IPV6, IPV6_RECVTCLASS): %w", err))
		}

		_ = setV4()
	})
	if err != nil {
		return fmt.Errorf("failed to control raw connection: %w", err)
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("failed to enable per-packet TOS reception: %w", errors.Join(errs...))
}

// socketIsIPv6 reports whether the socket is an IPv6 (possibly
// dual-stack) socket, from its bound address; the network hint decides
// when the address cannot be read.
func socketIsIPv6(fd int, network string) bool {
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		return network == "udp6"
	}
	_, v6 := sa.(*syscall.SockaddrInet6)
	return v6
}

// parseRecvTOS extracts the wire DSCP from the ancillary data returned by
// ReadMsgUDP. It is family-agnostic: sockets bound to 0.0.0.0/[::] are
// dual-stack, so the kernel may deliver an IPv4-shaped cmsg (level
// IPPROTO_IP, type IP_TOS (1) or 13/ipRecvTOSLinux, one-byte payload,
// dscp = (tos >> 2) & 0x3F) for IPv4 datagrams and an IPv6-shaped cmsg
// (level IPPROTO_IPV6, type IPV6_TCLASS, 4-byte int payload,
// dscp = (value >> 2) & 0x3F, the full dsfield byte DSCP << 2 | ECN) for
// IPv6 datagrams on the same socket. The network hint is a preference only:
// if cmsgs of both families are present, the one matching the hint is
// returned; otherwise the first recognized cmsg is used. It reports
// known=false when the OOB data is empty, malformed, truncated, or carries
// no matching control message, and never panics on arbitrary bytes.
func parseRecvTOS(oob []byte, network string) (int, bool) {
	if len(oob) == 0 {
		return 0, false
	}

	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, false
	}

	recognized := func(m syscall.SocketControlMessage) (int, bool) {
		switch {
		case m.Header.Level == syscall.IPPROTO_IP &&
			(m.Header.Type == syscall.IP_TOS || m.Header.Type == ipRecvTOSLinux ||
				(ipRecvTOSOption != 0 && m.Header.Type == ipRecvTOSOption)):
			if len(m.Data) < 1 {
				return 0, false
			}
			return (int(m.Data[0]) >> 2) & 0x3F, true
		case m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_TCLASS:
			if len(m.Data) < 4 {
				return 0, false
			}
			return (int(binary.NativeEndian.Uint32(m.Data[:4])) >> 2) & 0x3F, true
		default:
			return 0, false
		}
	}

	prefersV6 := network == "udp6"
	fallback := 0
	haveFallback := false
	for _, m := range msgs {
		dscp, ok := recognized(m)
		if !ok {
			continue
		}
		if (prefersV6 && m.Header.Level == syscall.IPPROTO_IPV6) ||
			(!prefersV6 && m.Header.Level == syscall.IPPROTO_IP) {
			return dscp, true
		}
		if !haveFallback {
			fallback, haveFallback = dscp, true
		}
	}
	if haveFallback {
		return fallback, true
	}
	return 0, false
}

// oobTruncated reports whether the ancillary-data buffer was too small for
// the control data the kernel wanted to deliver (MSG_CTRUNC); truncated
// control data cannot be trusted and must be treated as unknown.
func oobTruncated(flags int) bool {
	return flags&syscall.MSG_CTRUNC != 0
}
