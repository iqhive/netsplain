// Package server accepts measurement sessions and reports receiver-side results.
package server

import (
	"net"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
)

type connDiag struct {
	srv        *Server
	clientAddr string
	syn        *common.SYNInfo

	concurrentAtStart int

	counters common.HostCounters
	baseline chan struct{}
}

func (s *Server) beginConnDiag(conn net.Conn) *connDiag {
	d := &connDiag{
		srv:               s,
		clientAddr:        conn.RemoteAddr().String(),
		concurrentAtStart: s.otherTrackedConns(),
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
	if d.baseline != nil {
		<-d.baseline
		if delta := common.ReadHostCounters().Since(d.counters); delta != nil {
			delta.ConcurrentConns = max(d.concurrentAtStart, d.srv.otherTrackedConns())
			info.Host = delta
		}
	}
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
