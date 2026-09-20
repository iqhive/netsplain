package client

import (
	"net"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// earlyResponseRTTs bounds the ready-ack delay relative to the minimum RTT.
// Plain setup takes about two round trips; a request in a Fast Open SYN can
// receive a reply in one, potentially before the handshake ACK reaches
// all middleboxes on the path.
const earlyResponseRTTs = 1.5

func captureTCPStreamDiag(conn net.Conn, stream int, dial tcpDialInfo, uploadMbps float64, server *common.ServerConnInfo) common.TCPStreamDiag {
	d := common.TCPStreamDiag{
		Stream:            stream,
		TLS:               dial.TLS,
		FastOpenAttempted: dial.FastOpen,
		SYNBytes:          dial.SYNBytes,
		InitialSndWnd:     dial.InitialSndWnd,
		UploadMbps:        uploadMbps,
		Server:            server,
	}
	if conn != nil {
		if la := conn.LocalAddr(); la != nil {
			d.LocalAddr = la.String()
		}
	}
	if !dial.Start.IsZero() {
		if !dial.Connected.IsZero() {
			d.ConnectMs = millisBetween(dial.Start, dial.Connected)
		}
		if !dial.Ready.IsZero() {
			d.ReadyMs = millisBetween(dial.Start, dial.Ready)
		}
	}

	if conn != nil {
		if ks, ok := common.ReadTCPKernelStats(conn); ok {
			d.Kernel = ks
			syn := ks.SYNData
			d.SYNData = &syn
			d.FastOpenClientFail = ks.FastOpenClientFail
			if syn && ks.MinRTTUs > 0 && d.ReadyMs > 0 {
				d.EarlyResponse = d.ReadyMs < earlyResponseRTTs*float64(ks.MinRTTUs)/1000
			}
		}
	}
	d.Stalled, d.StallReason = classifyStreamStall(&d)
	return d
}

func applyStreamDiag(result *common.TestResult, conn net.Conn, stream int, dial tcpDialInfo) {
	diag := captureTCPStreamDiag(conn, stream, dial, result.MeanThroughput, result.ServerConn)
	result.ServerConn = nil
	result.TCPStreams = []common.TCPStreamDiag{diag}
	result.FastOpenAttempted = dial.FastOpen
	switch {
	case diag.SYNData != nil:
		result.FastOpenSuccessful = *diag.SYNData
	case !dial.FastOpen:
		result.FastOpenSuccessful = false
	}
}

// initialSndWnd reads the peer's advertised receive window (tcpi_snd_wnd)
// right after the ready ack, the base of the stall fingerprint (the box
// that loses the window scale lets about one SYN-ACK window through); 0
// when the platform has no TCP_INFO.
func initialSndWnd(conn net.Conn) uint32 {
	if ks, ok := common.ReadTCPKernelStats(conn); ok {
		return ks.SndWnd
	}
	return 0
}

// millisBetween is b-a in fractional milliseconds.
func millisBetween(a, b time.Time) float64 {
	return float64(b.Sub(a)) / float64(time.Millisecond)
}
