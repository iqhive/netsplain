// Package server accepts measurement sessions and reports receiver-side results.
package server

import (
	"context"
	"net"
	"net/netip"
	"sync"
)

// Caps on concurrent download (server->client) senders across TCP, QUIC and
// UDP. A download is the one phase in which the server is the bulk sender,
// so unlike uploads it must be admitted: without a cap a crowd of requesters
// (or one client with a huge --parallel) could turn the server into a
// saturating source. They are variables rather than constants only so tests
// can lower them; production code never writes them.
var (
	maxConcurrentDownloads = 128
	maxDownloadsPerIP      = 32
)

// acquireDownloadSlot admits one download sender for ip or reports busy. The
// returned release is idempotent, so a sender can call it on every exit path
// without double-freeing a slot. A server that is stopping admits nothing.
func (s *Server) acquireDownloadSlot(ip netip.Addr) (release func(), ok bool) {
	ip = ip.Unmap()

	s.dlMu.Lock()
	defer s.dlMu.Unlock()

	if s.dlCtx != nil && s.dlCtx.Err() != nil {
		return nil, false
	}
	if s.dlGlobal >= maxConcurrentDownloads || s.dlPerIP[ip] >= maxDownloadsPerIP {
		return nil, false
	}
	if s.dlPerIP == nil {
		s.dlPerIP = make(map[netip.Addr]int)
	}
	s.dlGlobal++
	s.dlPerIP[ip]++

	var once sync.Once
	return func() {
		once.Do(func() {
			s.dlMu.Lock()
			defer s.dlMu.Unlock()
			s.dlGlobal--
			switch {
			case s.dlPerIP[ip] <= 1:
				delete(s.dlPerIP, ip)

			default:
				s.dlPerIP[ip]--
			}
		})
	}, true
}

// downloadContext is the running server's download context, read under s.mu
// so the read is ordered after Start's write of it. The TCP and UDP loops
// are spawned after that write and see it for free; the QUIC accept loop
// predates it, so a QUIC handler must take the lock. Stop holds s.mu while
// it cancels the context and closes the sessions, but never waits on a QUIC
// handler, so the lock cannot deadlock. A never-started server has no
// context; Background stands in so callers need no nil check.
func (s *Server) downloadContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dlCtx == nil {
		return context.Background()
	}
	return s.dlCtx
}

// remoteIP returns the peer address used to limit downloads per IP for TCP
// and QUIC. Peers with an unparseable address share the zero-address bucket.
func remoteIP(conn interface{ RemoteAddr() net.Addr }) netip.Addr {
	addr := conn.RemoteAddr()
	if addr == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
