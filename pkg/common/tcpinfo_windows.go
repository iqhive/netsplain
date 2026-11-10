//go:build windows

package common

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioTCPInfo is SIO_TCP_INFO in mstcpip.h: _WSAIORW(IOC_VENDOR, 39).
const sioTCPInfo = windows.IOC_INOUT | windows.IOC_VENDOR | 39

// readTCPKernelStats reads SIO_TCP_INFO through the connection's raw
// socket, trying TCP_INFO_v2, v1 and v0 until the system accepts one (a
// system that predates a version rejects it; on current ones the first
// call answers).
func readTCPKernelStats(tc *net.TCPConn) (*TCPKernelStats, bool) {
	raw, err := tc.SyscallConn()
	if err != nil {
		return nil, false
	}
	var st *TCPKernelStats
	if err := raw.Control(func(fd uintptr) {
		st = sioTCPInfoFromSocket(windows.Handle(fd))
	}); err != nil || st == nil {
		return nil, false
	}
	return st, true
}

func sioTCPInfoFromSocket(s windows.Handle) *TCPKernelStats {
	// The buffer is larger than any known version: Windows rejects one
	// smaller than the structure it fills (WSAEFAULT) and returns the
	// structure's size.
	var buf [sioTCPInfoBufSize]byte
	for version := 2; version >= 0; version-- {
		in := uint32(version)
		var n uint32
		err := windows.WSAIoctl(s, sioTCPInfo, (*byte)(unsafe.Pointer(&in)), uint32(unsafe.Sizeof(in)), &buf[0], uint32(len(buf)), &n, nil, 0)
		if err != nil {
			continue
		}
		st, perr := tcpKernelStatsFromSIOTCPInfo(buf[:n], version)
		if perr != nil {
			continue
		}
		return st
	}
	return nil
}
