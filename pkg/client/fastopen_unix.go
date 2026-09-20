//go:build linux

package client

import (
	"crypto/tls"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func isTCPFastOpenSupported() bool {
	return true
}

// tcpiOptSynData is the TCP_INFO tcpi_options flag the kernel sets on an
// active opener whose SYN carried data that the peer acknowledged
// (TCPI_OPT_SYN_DATA in linux/tcp.h): the definitive sign that TCP Fast
// Open was used on the connection.
const tcpiOptSynData = 32

// tcpConnOf unwraps the TCP connection behind a plain or TLS net.Conn.
func tcpConnOf(conn net.Conn) *net.TCPConn {
	switch c := conn.(type) {
	case *net.TCPConn:
		return c
	case *tls.Conn:
		tcpConn, _ := c.NetConn().(*net.TCPConn)
		return tcpConn
	}
	return nil
}

// tcpInfoOf returns the kernel's TCP_INFO for the connection, or nil. It
// goes through x/sys/unix rather than a raw getsockopt syscall, which did not
// build on linux/386 (syscall.SYS_GETSOCKOPT is not defined there).
func tcpInfoOf(conn net.Conn) *unix.TCPInfo {
	tcpConn := tcpConnOf(conn)
	if tcpConn == nil {
		return nil
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return nil
	}
	var info *unix.TCPInfo
	if err := rawConn.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil {
		return nil
	}
	return info
}

// tcpFastOpenUsed reports whether the connection's SYN carried data
// (known=true with the kernel's verdict). The flag is only set once the
// SYN-ACK has arrived, so it must be read after the handshake completed.
func tcpFastOpenUsed(conn net.Conn) (used bool, known bool) {
	info := tcpInfoOf(conn)
	if info == nil {
		return false, false
	}
	return info.Options&tcpiOptSynData != 0, true
}

// tcpPathMTU reports the path MTU the kernel is using for the connection
// (0 when unknown).
func tcpPathMTU(conn net.Conn) int {
	info := tcpInfoOf(conn)
	if info == nil {
		return 0
	}
	return int(info.Pmtu)
}

func setupTCPFastOpenDialer(dialer *net.Dialer) *net.Dialer {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	dialer.Control = func(network, address string, c syscall.RawConn) error {
		var err error
		controlErr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1)
		})
		if controlErr != nil {
			return controlErr
		}
		return err
	}
	return dialer
}

func getTCPRetransmitStats(conn net.Conn) *TCPRetransmitStats {
	info := tcpInfoOf(conn)
	if info == nil {
		return nil
	}

	return &TCPRetransmitStats{
		TotalRetransmissions: info.Total_retrans,
		RTOTimeouts:          info.Total_rto,
		RTORecoveries:        info.Total_rto_recoveries,
		RTORecoveryTime:      info.Total_rto_time,
		Method:               "tcp_info_linux",
	}
}
