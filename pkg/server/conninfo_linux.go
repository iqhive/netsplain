//go:build linux

package server

import (
	"bytes"
	"net"
	"unsafe"

	"github.com/iqhive/netsplain/pkg/common"
	"golang.org/x/sys/unix"
)

// enableSaveSYN sets TCP_SAVE_SYN on a listening socket so every connection
// it accepts keeps a copy of the client's SYN (IP and TCP headers, as they
// arrived: after any NAT and with whatever options survived the path). It
// needs no privilege and costs ~100 bytes per connection until read.
func enableSaveSYN(listener net.Listener) error {
	tcpListener, ok := listener.(*net.TCPListener)
	if !ok {
		return errNotTCPListener
	}
	rawConn, err := tcpListener.SyscallConn()
	if err != nil {
		return err
	}
	var syscallErr error
	if err := rawConn.Control(func(fd uintptr) {
		syscallErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
	}); err != nil {
		return err
	}
	return syscallErr
}

// readSavedSYN returns the accepted connection's saved SYN headers, or nil
// when the listener did not save one. The kernel frees the copy on the first
// successful read, so call it once per connection.
//
// unix.GetsockoptString cannot be used: it truncates at the first NUL, and
// SYN headers are full of zero bytes. A raw getsockopt syscall does not
// build on linux/386 (no SYS_GETSOCKOPT; it goes through socketcall). So the
// read borrows GetsockoptTCPInfo, which hands the kernel a zeroed buffer of
// sizeof(struct tcp_info) (over 200 bytes, more than the 120-byte maximum
// of an IPv4 header with options plus a TCP header with options): the
// kernel copies the saved headers into it byte for byte, and
// common.ParseSavedSYN takes the lengths from the headers themselves, so
// the zero padding after them is ignored.
func readSavedSYN(conn net.Conn) []byte {
	tc := common.TCPConnOf(conn)
	if tc == nil {
		return nil
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return nil
	}
	var out []byte
	_ = rawConn.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVED_SYN)
		if err != nil || info == nil {
			return
		}
		buf := unsafe.Slice((*byte)(unsafe.Pointer(info)), unsafe.Sizeof(*info))

		if len(bytes.TrimRight(buf, "\x00")) == 0 {
			return
		}
		out = bytes.Clone(buf)
	})
	return out
}
