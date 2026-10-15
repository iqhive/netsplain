package server

import (
	"net"
	"sync/atomic"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
)

// connDiag gathers the server's view of one TCP/TLS test connection for
// common.ServerConnInfo: the client's SYN as it arrived, and a host-counter
// baseline to diff against when the result is sent. It is what lets a
// client behind NAT tell "lost on the path" from "reached this host and
// was dropped here", without privileges on either end.
type connDiag struct {
	srv        *Server
	clientAddr string
	syn        *common.SYNInfo
	// concurrentAtStart is how many other connections the server was
	// serving when this one began: host counters are host-wide, so a
	// reader needs to know whether other tests shared the interval.
	concurrentAtStart int
	// start is when the connection was accepted and last the most recent
	// view finish returned: the capture pin covers the connection from
	// start and judges it by last (capture_pin.go).
	start time.Time
	last  atomic.Pointer[common.ServerConnInfo]

	// counters is the host-counter baseline, filled by a goroutine that
	// closes baseline when done; baseline is nil until startBaseline.
	counters common.HostCounters
	baseline chan struct{}
}

// beginConnDiag starts a connection's diagnostics. It runs at the very top
// of handleTCPConnection, before the request is read: reading the saved
// SYN is one getsockopt, and the kernel keeps the copy only until then.
func (s *Server) beginConnDiag(conn net.Conn) *connDiag {
	d := &connDiag{
		srv:               s,
		clientAddr:        conn.RemoteAddr().String(),
		concurrentAtStart: s.otherTrackedConns(),
		start:             time.Now(),
	}
	if raw := readSavedSYN(conn); raw != nil {
		syn, err := common.ParseSavedSYN(raw)
		switch {
		case err != nil:
			iqlog.Debugf("Saved SYN from %s not parsed: %v", d.clientAddr, err)

		default:
			d.syn = syn
		}
	}
	return d
}

// startBaseline snapshots host counters for finish after a throughput
// request is decoded. It avoids counter reads for probes and incomplete
// connections. An independent goroutine keeps /proc reads off the ready
// acknowledgement path so diagnostics do not affect early-response timing.
// TCP_INFO supplies handshake statistics omitted by this later baseline.
func (d *connDiag) startBaseline() {
	if d == nil || d.baseline != nil {
		return
	}
	d.baseline = make(chan struct{})
	go func() {
		defer close(d.baseline)
		d.counters = common.ReadHostCounters()
	}()
}

// finish returns the server's view of the connection now: the saved SYN,
// the kernel's verdict on the SYN's data, the connection's TCP_INFO and
// how the host counters moved since startBaseline (Host is nil when it
// was not called). It may be called more than once (a bidirectional test
// reports after each leg); each call covers the connection from its start.
// A nil d returns nil.
func (d *connDiag) finish(conn net.Conn) *common.ServerConnInfo {
	if d == nil {
		return nil
	}
	info := &common.ServerConnInfo{ClientAddr: d.clientAddr, SYN: d.syn}
	if used, known := tcpFastOpenAccepted(conn); known {
		info.FastOpenAccepted = &used
	}
	if st, ok := common.ReadTCPKernelStats(conn); ok {
		info.TCP = st
	}

	info.CongestionControl, _ = common.TCPSocketCongestion(conn)
	if d.baseline != nil {
		<-d.baseline
		if delta := common.ReadHostCounters().Since(d.counters); delta != nil {
			delta.ConcurrentConns = max(d.concurrentAtStart, d.srv.otherTrackedConns())
			info.Host = delta
		}
	}
	d.last.Store(info)
	return info
}

// otherTrackedConns is the number of accepted TCP/TLS connections other
// than the caller's (which is tracked before its handler runs).
func (s *Server) otherTrackedConns() int {
	s.connsMu.Lock()
	n := len(s.conns)
	s.connsMu.Unlock()
	return max(n-1, 0)
}
