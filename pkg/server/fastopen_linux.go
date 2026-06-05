//go:build linux

package server

import (
	"crypto/tls"
	"net"

	"golang.org/x/sys/unix"
)

// tcpFastOpenQueueLen is the TCP_FASTOPEN value on Linux: the length of the
// queue of pending Fast Open requests.
const tcpFastOpenQueueLen = 128

// tcpiOptSynData is the TCP_INFO tcpi_options bit the kernel sets on both
// ends of a connection whose SYN carried data that was accepted
// (TCPI_OPT_SYN_DATA in linux/tcp.h).
const tcpiOptSynData = 32

func enableTCPFastOpenListener(listener net.Listener) error {
	tcpListener, ok := listener.(*net.TCPListener)
	if !ok {
		return errNotTCPListener
	}
	rawConn, err := tcpListener.SyscallConn()
	if err != nil {
		return err
	}
	var syscallErr error
	err = rawConn.Control(func(fd uintptr) {
		syscallErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN, tcpFastOpenQueueLen)
	})
	if err != nil {
		return err
	}
	return syscallErr
}

func isTCPFastOpenSupported() bool {
	return true
}

// tcpFastOpenAccepted asks the kernel whether the accepted SYN carried
// accepted data. known distinguishes an available verdict from an
// unsupported query.
func tcpFastOpenAccepted(conn net.Conn) (used bool, known bool) {
	var tcpConn *net.TCPConn
	switch c := conn.(type) {
	case *net.TCPConn:
		tcpConn = c
	case *tls.Conn:
		tcpConn, _ = c.NetConn().(*net.TCPConn)
	}
	if tcpConn == nil {
		return false, false
	}
	rawConn, err := tcpConn.SyscallConn()
	if err != nil {
		return false, false
	}
	var info *unix.TCPInfo
	if err := rawConn.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || info == nil {
		return false, false
	}
	return info.Options&tcpiOptSynData != 0, true
}
