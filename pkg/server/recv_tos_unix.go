//go:build !windows

package server

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"syscall"
)

// ipRecvTOSLinux is the IPv4 socket option for receiving the TOS byte on Linux.
const ipRecvTOSLinux = 13

// enableRecvTOS enables per-packet reception of the IP TOS / IPv6 traffic
// class via ancillary data (cmsg) so each received datagram reports the wire
// DSCP its IP header carried. For udp6 it sets IPV6_RECVTCLASS, which every
// supported unix platform defines. For udp4 it sets IP_RECVTOS, which is a
// Linux-specific option: per-packet wire verification is exercised on Linux,
// and other unix platforms no-op by design so the per-packet wire DSCP
// degrades to "unknown" (R-05). Callers treat failure as non-fatal: without
// the socket option the wire DSCP degrades to "unknown".
func (s *Server) enableRecvTOS(conn *net.UDPConn, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}

	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		if network == "udp6" {
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVTCLASS, 1)
			return
		}
		if runtime.GOOS != "linux" {
			// IP_RECVTOS (13) is Linux-specific; degrade gracefully to
			// per-packet TOS "unknown" instead of failing the socket.
			return
		}
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipRecvTOSLinux, 1)
	})
	if err != nil {
		return fmt.Errorf("failed to control raw connection: %w", err)
	}
	if setErr != nil {
		return fmt.Errorf("failed to enable per-packet TOS reception: %w", setErr)
	}
	return nil
}

// parseRecvTOS extracts the wire DSCP from the ancillary data returned by
// ReadMsgUDP. For udp4 it expects a cmsg at level IPPROTO_IP carrying a
// one-byte TOS payload (dscp = (tos >> 2) & 0x3F): the received-TOS cmsg
// arrives with type IP_TOS (1) or type 13 (ipRecvTOSLinux) depending on
// platform, so both plain-int values are accepted. For udp6 it expects a
// cmsg at level IPPROTO_IPV6 with type IPV6_TCLASS carrying an int payload;
// the kernel delivers the full dsfield byte (DSCP << 2 | ECN), so
// dscp = (value >> 2) & 0x3F, mirroring the udp4 conversion. It reports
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
	for _, m := range msgs {
		if network == "udp6" {
			if m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_TCLASS {
				if len(m.Data) < 4 {
					return 0, false
				}
				return (int(binary.NativeEndian.Uint32(m.Data[:4])) >> 2) & 0x3F, true
			}
			continue
		}
		if m.Header.Level == syscall.IPPROTO_IP &&
			(m.Header.Type == syscall.IP_TOS || m.Header.Type == ipRecvTOSLinux) {
			if len(m.Data) < 1 {
				return 0, false
			}
			return (int(m.Data[0]) >> 2) & 0x3F, true
		}
	}
	return 0, false
}

// oobTruncated reports whether the ancillary-data buffer was too small for
// the control data the kernel wanted to deliver (MSG_CTRUNC); truncated
// control data cannot be trusted and must be treated as unknown.
func oobTruncated(flags int) bool {
	return flags&syscall.MSG_CTRUNC != 0
}
