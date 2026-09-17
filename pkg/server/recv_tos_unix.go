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

func (s *Server) enableRecvTOS(conn *net.UDPConn, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}

	var errs []error
	err = rawConn.Control(func(fd uintptr) {
		if runtime.GOOS == "linux" {
			if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipRecvTOSLinux, 1); err != nil && !isOptionUnsupported(err) {
				errs = append(errs, fmt.Errorf("ipv4 (IPPROTO_IP, %d): %w", ipRecvTOSLinux, err))
			}
		}

		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVTCLASS, 1); err != nil && !isOptionUnsupported(err) {
			errs = append(errs, fmt.Errorf("ipv6 (IPPROTO_IPV6, IPV6_RECVTCLASS): %w", err))
		}
	})
	if err != nil {
		return fmt.Errorf("failed to control raw connection: %w", err)
	}
	if len(errs) == 0 {
		return nil
	}

	return fmt.Errorf("failed to enable per-packet TOS reception: %w", errors.Join(errs...))
}

func isOptionUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOPROTOOPT) || errors.Is(err, syscall.EOPNOTSUPP)
}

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
			(m.Header.Type == syscall.IP_TOS || m.Header.Type == ipRecvTOSLinux):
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
