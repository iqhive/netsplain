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
	var buf [sioTCPInfoV2Size]byte
	for version := 2; version >= 0; version-- {
		in := uint32(version)
		var n uint32
		size := uint32(sioTCPInfoSize(version))
		err := windows.WSAIoctl(s, sioTCPInfo, (*byte)(unsafe.Pointer(&in)), uint32(unsafe.Sizeof(in)), &buf[0], size, &n, nil, 0)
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
