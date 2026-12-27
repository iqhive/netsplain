package mpquic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	mpq "github.com/qoke/mp-quic-go"

	"github.com/iqhive/netsplain/pkg/common"
)

// ErrClosed is returned by Accept once the listener is closed.
var ErrClosed = errors.New("MP-QUIC listener closed")

// ListenConfig selects the listener address, certificate and path settings.
type ListenConfig struct {
	Network string
	Addr    string

	Certificate tls.Certificate

	Scheduler string
	MaxPaths  int

	noPathTags bool

	alpns []string
}

// Listener accepts connections using the supported MP-QUIC ALPN.
type Listener struct {
	sock      *socket
	tr        *mpq.Transport
	ln        *mpq.Listener
	scheduler string
	maxPaths  int
	closed    atomic.Bool

	mu    sync.Mutex
	conns map[*ServerConn]struct{}
}

// createdKey is the connection-context key of the time the connection's
// first Initial was processed (connContext).
type createdKey struct{}

// freshTupleWindow: a tuple whose first datagram arrived at most this long
// before its connection's first Initial was processed is that connection's
// own, so its counters start with the connection (an older one would be a
// previous connection from the same client port).
const freshTupleWindow = 2 * time.Second

// Listen opens an MP-QUIC listener with the supplied settings.
func Listen(cfg ListenConfig) (*Listener, error) {
	scheduler := cfg.Scheduler
	if scheduler == "" {
		scheduler = common.DefaultMPQUICScheduler
	}
	newCtrl, err := controllerFactory(scheduler)
	if err != nil {
		return nil, err
	}
	maxPaths := cfg.MaxPaths
	if maxPaths <= 0 {
		maxPaths = common.DefaultMPQUICMaxPaths
	}
	network := cfg.Network
	if network == "" {
		network = "udp"
	}
	laddr, err := net.ResolveUDPAddr(network, cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("resolve MP-QUIC address: %w", err)
	}
	sock, err := listenSocket(network, laddr)
	if err != nil {
		return nil, err
	}
	sock.tagSink = !cfg.noPathTags
	l := &Listener{sock: sock, scheduler: scheduler, maxPaths: maxPaths, conns: map[*ServerConn]struct{}{}}
	sock.clients = l.clients
	l.tr = &mpq.Transport{Conn: sock, ConnContext: connContext}
	qc := baseConfig(maxPaths)
	qc.MultipathControllerFactory = func() mpq.MultipathController { return newCtrl() }

	alpns := []string{common.MPQUICALPN}
	if cfg.alpns != nil {
		alpns = cfg.alpns
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cfg.Certificate},
		NextProtos:   alpns,
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := l.tr.Listen(tlsConf, qc)
	if err != nil {
		_ = l.tr.Close()
		_ = sock.Close()
		return nil, err
	}
	l.ln = ln
	return l, nil
}

// connContext records when a new connection's first Initial was processed
// (the fork calls it then, right before it creates the connection and,
// through the factory, its controller).
func connContext(ctx context.Context, _ *mpq.ClientInfo) (context.Context, error) {
	return context.WithValue(ctx, createdKey{}, time.Now()), nil
}

// Addr returns the bound address.
func (l *Listener) Addr() *net.UDPAddr { return l.sock.UDPConn.LocalAddr().(*net.UDPAddr) }

// Port returns the bound UDP port.
func (l *Listener) Port() int { return int(l.sock.port) }

func (l *Listener) Accept(ctx context.Context) (*ServerConn, error) {
	conn, err := l.ln.Accept(ctx)
	if err != nil {
		if l.closed.Load() {
			return nil, fmt.Errorf("%w: %v", ErrClosed, err)
		}
		return nil, err
	}

	ctrl, _ := conn.MultipathController().(*statsController)
	created, _ := conn.Context().Value(createdKey{}).(time.Time)
	c := &ServerConn{conn: conn, ctrl: ctrl, l: l}
	c.last = c.baseline(created)
	l.mu.Lock()
	l.conns[c] = struct{}{}
	l.mu.Unlock()
	return c, nil
}

// clients returns the tuples of the accepted connections, the address each
// came from and those of its paths, with the connection's tag token.
func (l *Listener) clients() []tagKey {
	l.mu.Lock()
	conns := slices.Collect(maps.Keys(l.conns))
	l.mu.Unlock()
	var out []tagKey
	for _, c := range conns {
		c.mu.Lock()
		token := c.token
		c.mu.Unlock()
		out = append(out, tagKey{token: token, remote: addrPortOf(c.conn.RemoteAddr())})
		for _, p := range c.conn.Paths() {
			out = append(out, tagKey{token: token, remote: addrPortOf(p.RemoteAddr)})
		}
	}
	return out
}

// Close closes every live connection with an error (the fork's
// Transport.Close does not notify peers, who would otherwise wait out
// their idle timeout), then the listener, the transport and the socket,
// which frees the port at once.
func (l *Listener) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	l.mu.Lock()
	conns := make([]*ServerConn, 0, len(l.conns))
	for c := range l.conns {
		conns = append(conns, c)
	}
	l.mu.Unlock()
	for _, c := range conns {
		_ = c.CloseWithError(0, "server stopped")
	}
	err := l.ln.Close()
	_ = l.tr.Close()
	_ = l.sock.Close()
	return err
}

// ServerConn is an accepted MP-QUIC connection.
type ServerConn struct {
	conn *mpq.Conn
	ctrl *statsController
	l    *Listener

	mu   sync.Mutex
	last Snapshot
	// token is the client's path-tag token (SetPathTag); zero for a
	// client that sends none.
	token pathToken

	// release runs Release's work once; a concurrent caller waits for it.
	release sync.Once
}

// AcceptStream waits for the client's next stream.
func (c *ServerConn) AcceptStream(ctx context.Context) (Stream, error) {
	st, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// CloseWithError closes the connection with an application error code.
func (c *ServerConn) CloseWithError(code uint64, reason string) error {
	return c.conn.CloseWithError(mpq.ApplicationErrorCode(code), reason)
}

// RemoteAddr is the client's handshake (path 0) address.
func (c *ServerConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// Context is done when the connection is closed.
func (c *ServerConn) Context() context.Context { return c.conn.Context() }

// Negotiated reports whether multipath was negotiated with the client.
func (c *ServerConn) Negotiated() bool { return c.conn.ConnectionState().SupportsMultipath }

// snapshot returns the counters of this connection's tuples: its handshake
// address and every client tuple its controller has added as a path. A leg
// boundary (resetPeaks) starts a new period of congestion peaks.
func (c *ServerConn) snapshot(resetPeaks bool) Snapshot {
	paths := controllerPaths(c.ctrl, c.conn.Paths(), resetPeaks)
	remotes := map[netip.AddrPort]bool{addrPortOf(c.conn.RemoteAddr()): true}
	for _, p := range paths {
		if p.remote.IsValid() {
			remotes[p.remote] = true
		}
	}
	return Snapshot{
		at:    time.Now(),
		flows: c.l.sock.snapshot(func(r netip.AddrPort) bool { return remotes[r] }),
		paths: paths,
	}
}

// baseline is where the connection's counters start. Its client counts
// from its first packet (a fresh socket and controller), so the server
// does too: a tuple first seen with this connection's first Initial, and
// the controller (created for it), start at zero, and both ends then count
// the handshake alike. A tuple already counted before (an earlier
// connection from the same client port) starts from its value at Accept.
func (c *ServerConn) baseline(created time.Time) Snapshot {
	s := c.snapshot(false)
	s.paths = nil
	if created.IsZero() {
		return s
	}
	from := created.Add(-freshTupleWindow).UnixNano()
	for k, f := range s.flows {
		if f.firstRx >= from {
			delete(s.flows, k)
		}
	}
	return s
}

// SetPathTag ties the client's path tags to this connection: tag is the
// token from the test's init line (ClientConn.PathTag). An empty or
// malformed token is ignored (a client may omit it), and the flows
// then carry no client address.
func (c *ServerConn) SetPathTag(tag string) {
	token, ok := parsePathToken(tag)
	if !ok {
		return
	}
	c.mu.Lock()
	c.token = token
	c.mu.Unlock()
}

// LegFlows returns this connection's per-tuple counters since the previous
// call (or since its first packet), with the controller's figures of the path using
// each tuple: one leg of the throughput test per call. A tuple a path tag
// arrived from carries the client address the tag named (ClientLocal).
func (c *ServerConn) LegFlows() []common.MPQUICFlow {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.snapshot(true)
	out := legFlows(c.l.sock, c.last, now)
	c.last = now
	if c.token != (pathToken{}) {
		tagged := c.l.sock.tagged(c.token)
		for i := range out {
			r, ok := parseTuple(out[i].Remote)
			if !ok {
				continue
			}
			if local, ok := tagged[r]; ok {
				out[i].ClientLocal = local.String()
			}
		}
	}
	return out
}

// Release forgets the connection and sweeps idle tuple counters. It is
// idempotent; concurrent callers wait for connection and path-tag removal
// to complete before returning.
func (c *ServerConn) Release() {
	c.release.Do(func() {
		c.mu.Lock()
		token := c.token
		c.mu.Unlock()
		if token != (pathToken{}) {
			c.l.sock.forgetTags(token)
		}
		c.l.mu.Lock()
		delete(c.l.conns, c)
		c.l.mu.Unlock()
		c.l.sock.sweepIdle(time.Now())
	})
}
