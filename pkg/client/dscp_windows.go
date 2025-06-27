//go:build windows

package client

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

const (
	IP_TOS      = 3
	IPV6_TCLASS = 39
	SOL_SOCKET  = 0xffff
	SO_PRIORITY = 12
)

func (c *Client) setDSCP(conn *net.UDPConn, dscp int, network string) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}

	tosValue := dscp << 2

	var setErr error
	err = rawConn.Control(func(fd uintptr) {
		switch {
		case network == "udp4":
			setErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_TOS, tosValue)

		default:
			setErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, IPV6_TCLASS, tosValue)
		}
	})

	if err != nil {
		return fmt.Errorf("failed to control raw connection: %w", err)
	}
	if setErr != nil {
		if c.verbose {
			fmt.Printf("Warning: Failed to set DSCP value %d on Windows: %v\n", dscp, setErr)
		}
		return nil
	}

	return nil
}
