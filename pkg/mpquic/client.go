// Package mpquic provides the IETF Multipath QUIC measurement transport.
package mpquic

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	mpq "github.com/qoke/mp-quic-go"

	"github.com/iqhive/netsplain/pkg/common"
)

// Stream is an MP-QUIC stream as netsplain's framed throughput protocol
// uses it (the fork's *Stream; its StreamID type is the fork's, so it is
// left out).
type Stream interface {
	io.Reader
	io.Writer
	io.Closer
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// DialConfig describes an MP-QUIC client connection.
type DialConfig struct {
	// Server is the server's MP-QUIC address.
	Server netip.AddrPort
	// LocalAddrs are the client's source addresses, all in Server's family,
	// primary first: one path each. None means one path from the address
	// the routing table picks for Server.
	LocalAddrs []netip.Addr
	// Scheduler is a common.MPQUICScheduler* name ("" is round-robin);
	// MaxPaths 0 is common.DefaultMPQUICMaxPaths.
	Scheduler string
	MaxPaths  int

	// TLSConfig is cloned; connections use the supported ALPN and TLS 1.3.
	TLSConfig *tls.Config
	// HandshakeTimeout bounds the handshake; 0 means HandshakeTimeout.
	HandshakeTimeout time.Duration

	// noPathTags suppresses the path token and tag datagrams during tests.
	noPathTags bool
}

// ClientConn is a dialled MP-QUIC connection with its own socket,
// transport and multipath controller.
type ClientConn struct {
	conn      *mpq.Conn
	tr        *mpq.Transport
	sock      *socket
	ctrl      *statsController
	server    netip.AddrPort
	locals    []netip.Addr
	dialStart time.Time
	closeOnce sync.Once
	// token identifies this connection's path tags (pathtag.go); zero
	// when tags are off.
	token pathToken
	// probes tracks the goroutines validating the extra paths (openPaths);
	// Close waits for them.
	probes sync.WaitGroup
	// pathErrs holds why an extra path failed (PathErrors).
	pathMu   sync.Mutex
	pathErrs map[netip.Addr]error
}

// pathProbeTimeout bounds the validation of an extra path: a path not
// validated by then is abandoned (its path ID is used up), and the test
// runs on the others.
const pathProbeTimeout = 5 * time.Second

// Dial opens a family-specific socket and one path per configured local
// address. Extra paths open after the handshake. Address advertisement stays
// off so container and VPN addresses are not disclosed. Errors are classified
// by Classify.
func Dial(ctx context.Context, cfg DialConfig) (*ClientConn, error) {
	server := unmapAP(cfg.Server)
	if !server.IsValid() {
		return nil, fmt.Errorf("invalid MP-QUIC server address %v", cfg.Server)
	}
	locals := cfg.LocalAddrs
	if len(locals) == 0 {
		if src, err := routeSource(server); err == nil {
			locals = []netip.Addr{src}
		}
	}
	sock, err := openClientSocket(server.Addr(), locals)
	if err != nil {
		return nil, err
	}
	return dialOn(ctx, cfg, server, sock)
}

func dialOn(ctx context.Context, cfg DialConfig, server netip.AddrPort, sock *socket) (*ClientConn, error) {
	ctrl, err := newController(cfg.Scheduler)
	if err != nil {
		_ = sock.Close()
		return nil, err
	}
	maxPaths := cfg.MaxPaths
	if maxPaths <= 0 {
		maxPaths = common.DefaultMPQUICMaxPaths
	}
	qc := baseConfig(maxPaths)
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = HandshakeTimeout
	}
	qc.HandshakeIdleTimeout = timeout
	qc.MultipathController = ctrl
	var tlsConf *tls.Config
	switch {
	case cfg.TLSConfig != nil:
		tlsConf = cfg.TLSConfig.Clone()

	default:
		tlsConf = &tls.Config{}
	}

	tlsConf.NextProtos = []string{common.MPQUICALPN}
	tlsConf.MinVersion = tls.VersionTLS13

	tr := &mpq.Transport{Conn: sock}

	dialCtx, cancel := context.WithTimeout(ctx, timeout+time.Second)
	defer cancel()
	start := time.Now()
	conn, err := tr.Dial(dialCtx, net.UDPAddrFromAddrPort(server), tlsConf, qc)
	if err != nil {
		_ = tr.Close()
		_ = sock.Close()
		return nil, wrapDialError(err, ctx, dialCtx)
	}
	c := &ClientConn{
		conn:      conn,
		tr:        tr,
		sock:      sock,
		ctrl:      ctrl,
		server:    server,
		locals:    append([]netip.Addr(nil), sock.locals...),
		dialStart: start,
	}
	c.openPaths()
	if !cfg.noPathTags {
		c.token = newPathToken()
		c.sock.sendPathTags(c.token, server)
	}
	return c, nil
}

// openPaths opens and probes an IETF Multipath QUIC path for each extra
// local address. Explicit paths are required because the socket reports a
// concrete primary address. Without negotiated multipath it opens no paths.
// WaitPaths checks whether the paths carry traffic.
func (c *ClientConn) openPaths() {
	if len(c.locals) < 2 || !c.Negotiated() {
		return
	}
	for _, a := range c.locals[1:] {
		local := net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, c.sock.port))
		p, err := c.conn.AddPathFromAddr(local, nil)
		if err != nil {
			c.setPathError(a, err)
			continue
		}
		c.probes.Add(1)
		go func() {
			defer c.probes.Done()

			ctx, cancel := context.WithTimeout(c.conn.Context(), pathProbeTimeout)
			defer cancel()
			if err := p.Probe(ctx); err != nil && c.conn.Context().Err() == nil {
				c.setPathError(a, err)
			}
		}()
	}
}

func (c *ClientConn) setPathError(a netip.Addr, err error) {
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	if c.pathErrs == nil {
		c.pathErrs = map[netip.Addr]error{}
	}
	c.pathErrs[a] = err
}

// PathErrors reports why an extra source address could not open a path.
// A failed path is abandoned while the connection continues over other paths.
func (c *ClientConn) PathErrors() map[netip.Addr]error {
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	if len(c.pathErrs) == 0 {
		return nil
	}
	out := make(map[netip.Addr]error, len(c.pathErrs))
	for a, err := range c.pathErrs {
		out[a] = err
	}
	return out
}

// routeSource returns the local address the routing table uses towards
// server (connecting a UDP socket sends nothing).
func routeSource(server netip.AddrPort) (netip.Addr, error) {
	network := "udp4"
	if server.Addr().Is6() {
		network = "udp6"
	}
	c, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(server))
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	src := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	if src.Zone() != "" || src.IsLinkLocalUnicast() {
		return netip.Addr{}, fmt.Errorf("link-local source %s", src)
	}
	return src, nil
}

// OpenStream opens the connection's bidirectional stream.
func (c *ClientConn) OpenStream(ctx context.Context) (Stream, error) {
	st, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// PathTag is the token of this connection's path tags, for the test's init
// line (the server's ServerConn.SetPathTag); "" when tags are off.
func (c *ClientConn) PathTag() string {
	if c.token == (pathToken{}) {
		return ""
	}
	return c.token.String()
}

// Negotiated reports whether the server accepted multipath (both ends
// advertised it); without it the connection runs single-path QUIC.
func (c *ClientConn) Negotiated() bool { return c.conn.ConnectionState().SupportsMultipath }

// LocalAddrs returns the local addresses in use, primary first: the
// configured ones, or the routing table's source when none was given.
func (c *ClientConn) LocalAddrs() []netip.Addr { return slices.Clone(c.locals) }

// Server returns the server address dialled (unmapped).
func (c *ClientConn) Server() netip.AddrPort { return c.server }

// Snapshot returns the connection's counters now: the socket's tuples
// towards the server and the controller's paths (whose congestion peaks
// run since the last leg boundary, which Snapshot does not move).
func (c *ClientConn) Snapshot() Snapshot { return c.snapshot(false) }

// legSnapshot is Snapshot at a leg's end: the controller's congestion
// peaks start a new period for the next leg.
func (c *ClientConn) legSnapshot() Snapshot { return c.snapshot(true) }

func (c *ClientConn) snapshot(resetPeaks bool) Snapshot {
	return Snapshot{
		at:    time.Now(),
		flows: c.sock.snapshot(func(r netip.AddrPort) bool { return r == c.server }),
		paths: controllerPaths(c.ctrl, c.conn.Paths(), resetPeaks),
	}
}

// tuples returns the client's paths in path-ID order: the controller's
// once multipath is negotiated (it registers path 0 then), else the one
// path the socket carries.
func (c *ClientConn) tuples(s Snapshot) []pathStat {
	if len(s.paths) > 0 {
		out := slices.Clone(s.paths)
		for i := range out {
			if !out[i].remote.IsValid() {
				out[i].remote = c.server
			}
		}
		return out
	}
	local := addrPortOf(c.sock.LocalAddr())
	return []pathStat{{id: 0, local: local, remote: c.server}}
}

// Legs returns a tracker of this connection's test legs, counting from
// the connection's first packet, as the server's LegFlows do: the socket
// and the controller are the connection's own, so they start at zero.
func (c *ClientConn) Legs() *Legs { return &Legs{c: c} }

// pathWaitMin / pathWaitMax bound WaitPaths: at least long enough for a
// few loopback round trips, at most a fraction of a short test.
const (
	pathWaitMin = 500 * time.Millisecond
	pathWaitMax = 2 * time.Second
)

// WaitPaths waits, bounded by max(500 ms, 10 x SRTT) capped at 2 s, until
// every local address has carried packets in both directions, and returns
// the addresses that had not. The extra paths start 2-3 round trips after
// the handshake (openPaths: the client sends a PATH_CHALLENGE on the new
// path, with a connection ID of a new path ID, and sends data only once the
// PATH_RESPONSE is back; the server answers on the same path), so a
// measurement that starts at once under-reports the first interval.
// Nothing is sent on the stream. A path that failed (PathErrors) is not
// waited for. It then tags every path once more (pathtag.go): a tag lost
// at dial time, or a NAT mapping that changed while the path came up,
// still gets matched.
func (c *ClientConn) WaitPaths(ctx context.Context) []netip.Addr {
	if c.token != (pathToken{}) {
		defer c.sock.sendPathTags(c.token, c.server)
	}
	if len(c.locals) < 2 {
		return nil
	}
	bound := min(max(pathWaitMin, 10*c.conn.ConnectionStats().SmoothedRTT), pathWaitMax)
	deadline := time.Now().Add(bound)
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		missing := c.pathsDown()
		if len(missing) == 0 || time.Now().After(deadline) || c.allFailed(missing) {
			return missing
		}
		select {
		case <-ctx.Done():
			return missing
		case <-c.conn.Context().Done():
			return missing
		case <-tick.C:
		}
	}
}

// allFailed reports whether every address in addrs has a failed path
// (PathErrors): there is nothing left to wait for.
func (c *ClientConn) allFailed(addrs []netip.Addr) bool {
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	for _, a := range addrs {
		if c.pathErrs[a] == nil {
			return false
		}
	}
	return true
}

// pathsDown returns the local addresses that have not yet both sent to and
// received from the server.
func (c *ClientConn) pathsDown() []netip.Addr {
	flows := c.sock.snapshot(func(r netip.AddrPort) bool { return r == c.server })
	var out []netip.Addr
	for _, a := range c.locals {
		f := flows[flowKey{local: a, remote: c.server}]
		if f.txPackets == 0 || f.rxPackets == 0 {
			out = append(out, a)
		}
	}
	return out
}

// Abort closes the connection with an application error (cancellation);
// Close still releases the transport and socket.
func (c *ClientConn) Abort(reason string) {
	_ = c.conn.CloseWithError(0, reason)
}

// Close closes the connection (notifying the server), then the transport
// and the socket, in that order: the fork's Transport.Close sends nothing
// to peers, and the socket is not the transport's to close.
func (c *ClientConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.conn.CloseWithError(0, "test complete")

		c.probes.Wait()
		_ = c.tr.Close()
		_ = c.sock.Close()
	})
	return err
}
