//go:build !windows

package client

import (
	"fmt"
	"net"
	"syscall"
)

// dscpMayBeIgnored: these systems mark packets as asked, or say they will
// not.
const dscpMayBeIgnored = false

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
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tosValue)

		default:
			setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, tosValue)
		}
	})

	if err != nil {
		return fmt.Errorf("failed to control raw connection: %w", err)
	}
	if setErr != nil {
		return fmt.Errorf("failed to set DSCP value: %w", setErr)
	}

	return nil
}
