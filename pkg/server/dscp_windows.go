//go:build windows

package server

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

const (
	IP_TOS      = 3
	IPV6_TCLASS = 39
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
			tosValue, getErr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_TOS)

		default:
			tosValue, getErr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, IPV6_TCLASS)
		}
	})

	if err != nil {
		return -1, fmt.Errorf("failed to control raw connection: %w", err)
	}
	if getErr != nil {
		if s.verbose {
			fmt.Printf("Warning: Failed to read DSCP value on Windows: %v\n", getErr)
		}
		return -1, nil
	}

	dscp := (tosValue >> 2) & 0x3F
	return dscp, nil
}
