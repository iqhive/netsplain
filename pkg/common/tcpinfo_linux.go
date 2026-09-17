//go:build linux

package common

import (
	"net"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// readTCPKernelStats reads TCP_INFO through the connection's raw socket.
func readTCPKernelStats(tc *net.TCPConn) (*TCPKernelStats, bool) {
	raw, err := tc.SyscallConn()
	if err != nil {
		return nil, false
	}
	var st *TCPKernelStats
	if err := raw.Control(func(fd uintptr) {
		st, _ = TCPKernelStatsFromFD(int(fd))
	}); err != nil || st == nil {
		return nil, false
	}
	return st, true
}

// TCPKernelStatsFromFD reads TCP_INFO for a raw socket descriptor (for
// callers that drive sockets with x/sys/unix directly, such as the
// investigation's trial dialer).
//
// It goes through unix.GetsockoptTCPInfo (a raw getsockopt syscall does not
// build on linux/386). The kernel writes its struct tcp_info over the Go
// struct byte for byte, so bytes 6 and 7 - padding in x/sys's TCPInfo,
// tcpi_snd_wscale:4/tcpi_rcv_wscale:4 and
// tcpi_delivery_rate_app_limited:1/tcpi_fastopen_client_fail:2 in the
// kernel's - hold the window scales and the TFO failure reason; they are
// read straight from that memory. Bitfields are allocated from the least
// significant bit on every little-endian Linux ABI and from the most
// significant on big-endian ones.
func TCPKernelStatsFromFD(fd int) (*TCPKernelStats, error) {
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return nil, err
	}
	raw := (*[8]byte)(unsafe.Pointer(info))
	b6, b7 := raw[6], raw[7]
	var snd, rcv uint8
	var fail FastOpenClientFail
	switch {
	case hostLittleEndian():
		snd, rcv = b6&0x0f, b6>>4
		fail = FastOpenClientFail((b7 >> 1) & 0x03)

	default:
		snd, rcv = b6>>4, b6&0x0f
		fail = FastOpenClientFail((b7 >> 5) & 0x03)
	}
	return &TCPKernelStats{
		State:              info.State,
		CAState:            info.Ca_state,
		Options:            info.Options,
		SYNData:            info.Options&tcpiOptSynData != 0,
		SndWScale:          snd,
		RcvWScale:          rcv,
		FastOpenClientFail: fail,
		RTOUs:              info.Rto,
		RTTUs:              info.Rtt,
		RTTVarUs:           info.Rttvar,
		MinRTTUs:           info.Min_rtt,
		SndMSS:             info.Snd_mss,
		AdvMSS:             info.Advmss,
		PMTU:               info.Pmtu,
		SndCwnd:            info.Snd_cwnd,
		SndSSThresh:        info.Snd_ssthresh,
		SndWnd:             info.Snd_wnd,
		RcvWnd:             info.Rcv_wnd,
		Unacked:            info.Unacked,
		Lost:               info.Lost,
		Retrans:            info.Retrans,
		TotalRetrans:       info.Total_retrans,
		TotalRTO:           info.Total_rto,
		TotalRTORecoveries: info.Total_rto_recoveries,
		TotalRTOTimeMs:     info.Total_rto_time,
		NoRTOCounts:        !tcpInfoHasRTOCounts(),
		BytesSent:          info.Bytes_sent,
		BytesAcked:         info.Bytes_acked,
		BytesRetrans:       info.Bytes_retrans,
		BytesReceived:      info.Bytes_received,
		SegsOut:            info.Segs_out,
		SegsIn:             info.Segs_in,
		DataSegsOut:        info.Data_segs_out,
		DataSegsIn:         info.Data_segs_in,
		RwndLimitedUs:      info.Rwnd_limited,
		SndbufLimitedUs:    info.Sndbuf_limited,
		BusyTimeUs:         info.Busy_time,
		DeliveryRateBps:    info.Delivery_rate,
		NotsentBytes:       info.Notsent_bytes,
		ReordSeen:          info.Reord_seen,
		DSACKDups:          info.Dsack_dups,
		RcvOOOPack:         info.Rcv_ooopack,
	}, nil
}

// tcpInfoHasRTOCounts reports whether the running kernel fills
// tcpi_total_rto (Linux 6.7+). GetsockoptTCPInfo does not return how many
// bytes the kernel wrote, so the release is the only cheap way to tell a
// zero count from a missing field; it is read once.
var tcpInfoHasRTOCounts = sync.OnceValue(func() bool {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return false
	}
	return kernelReportsTotalRTO(unix.ByteSliceToString(uts.Release[:]))
})

// tcpiOptSynData is TCPI_OPT_SYN_DATA in linux/tcp.h.
const tcpiOptSynData = 32

// hostLittleEndian reports the byte order the kernel laid tcp_info's
// bitfields out in.
func hostLittleEndian() bool {
	x := uint16(1)
	return *(*byte)(unsafe.Pointer(&x)) == 1
}
