//go:build !windows

// Package server accepts measurement sessions and reports receiver-side results.
package server

import (
	"fmt"
	"net"
	"syscall"
)

func (s *Server) getDSCP(conn *net.UDPConn, network string) (int, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return -1, fmt.Errorf("failed to get raw connection: %w", err)
	}

	var tosValue int
	var getErr error

	err = rawConn.Control(func(fd uintptr) {
		switch {
		case network == "udp4":
			tosValue, getErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS)

		default:
			tosValue, getErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS)
		}
	})

	if err != nil {
		return -1, fmt.Errorf("failed to control raw connection: %w", err)
	}
	if getErr != nil {
		return -1, fmt.Errorf("failed to get DSCP value: %w", getErr)
	}

	dscp := (tosValue >> 2) & 0x3F
	return dscp, nil
}
