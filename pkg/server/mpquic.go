package server

import (
	"context"
	"errors"
	"fmt"
	"net"

	"bitbucket.org/iqhive/iqlog/v3"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/mpquic"
)

// mpquicState is the MP-QUIC listener's configuration and runtime state.
// opts is set by SetMPQUIC before Start; the rest belongs to Start/Stop
// (callers hold s.mu).
type mpquicState struct {
	// opts nil keeps the listener off (the default).
	opts *common.MPQUICOptions
	// ln is the running listener (its own socket and transport); nil when
	// stopped or when it failed to start.
	ln *mpquic.Listener
}

// SetMPQUIC enables the MP-QUIC listener for the next Start with opts
// (Port 0 binds an ephemeral port; Scheduler and MaxPaths default when
// zero; LocalAddrs is ignored), or disables it with nil, the default. It
// must be called while the server is stopped. The listener is best effort:
// Start logs a warning and runs without it when it cannot be opened.
func (s *Server) SetMPQUIC(opts *common.MPQUICOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if opts == nil {
		s.mpquic.opts = nil
		return
	}
	o := opts.WithDefaults(false)
	o.LocalAddrs = nil
	s.mpquic.opts = &o
}

// MPQUICListening reports whether the MP-QUIC listener is running.
func (s *Server) MPQUICListening() bool { return s.mpquicPort() != 0 }

// GetMPQUICPort returns the MP-QUIC listener's UDP port (the bound one
// when SetMPQUIC asked for port 0), or 0 when it is not running.
func (s *Server) GetMPQUICPort() int { return s.mpquicPort() }

// mpquicPort reads the running listener's port from the advertised
// capabilities (stored by Start, cleared by Stop), so it needs no lock.
func (s *Server) mpquicPort() int {
	if caps := s.caps.Load(); caps != nil {
		return caps.mpquicPort
	}
	return 0
}

func (s *Server) startMPQUIC(caps *listenerCaps) error {
	opts := *s.mpquic.opts
	if opts.Port < 0 || opts.Port > 65535 {
		return fmt.Errorf("invalid MP-QUIC port %d", opts.Port)
	}

	cert, err := s.quicCertificate()
	if err != nil {
		return fmt.Errorf("failed to load the TLS certificate: %w", err)
	}
	ln, err := mpquic.Listen(mpquic.ListenConfig{
		Network:     s.udpListenNetwork(),
		Addr:        s.hostPort(opts.Port),
		Certificate: cert,
		Scheduler:   opts.Scheduler,
		MaxPaths:    opts.MaxPaths,
	})
	if err != nil {
		return fmt.Errorf("failed to open UDP port %d: %w", opts.Port, err)
	}
	s.mpquic.ln = ln
	caps.mpquicPort = ln.Port()
	iqlog.Infof("MP-QUIC listener on %s (ALPN %s, scheduler %s, max %d paths)", ln.Addr(), common.MPQUICALPN, opts.Scheduler, opts.MaxPaths)

	go s.acceptMPQUIC(ln, opts)
	return nil
}

// acceptMPQUIC serves ln's connections until it is closed, like the
// standard QUIC listener's accept loop.
func (s *Server) acceptMPQUIC(ln *mpquic.Listener, opts common.MPQUICOptions) {
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			if errors.Is(err, mpquic.ErrClosed) {
				return
			}
			s.mu.Lock()
			running := s.running
			s.mu.Unlock()
			if running {
				iqlog.Errorf("Error accepting MP-QUIC connection: %v", err)
			}
			return
		}
		session := &mpquicSession{conn: conn, opts: opts}
		if !s.trackQUIC(session) {
			_ = session.CloseWithError(0, "server stopped")
			conn.Release()
			continue
		}
		go func() {
			defer conn.Release()
			defer s.untrackQUIC(session)
			s.handleQUICSession(session)
		}()
	}
}

// stopMPQUIC closes the MP-QUIC listener, transport and socket, freeing the
// port at once. Sessions were already closed with an error by closeConns.
// A no-op when the listener is not running. Callers hold s.mu.
func (s *Server) stopMPQUIC() {
	if s.mpquic.ln == nil {
		return
	}
	if err := s.mpquic.ln.Close(); err != nil {
		iqlog.Debugf("MP-QUIC listener close: %v", err)
	}
	s.mpquic.ln = nil
}

// mpquicSession adapts an MP-QUIC connection to quicSession. It is a
// pointer so the tracked-session set can key on it.
type mpquicSession struct {
	conn *mpquic.ServerConn
	opts common.MPQUICOptions
}

func (m *mpquicSession) AcceptStream(ctx context.Context) (quicStream, error) {
	st, err := m.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (m *mpquicSession) CloseWithError(code uint64, reason string) error {
	return m.conn.CloseWithError(code, reason)
}

// pathTagger is a session that can tie a client's path tags to its
// connection (the MP-QUIC session); the init line's "path-tag" goes there.
type pathTagger interface {
	SetPathTag(tag string)
}

// SetPathTag hands the init line's path-tag token to the connection, whose
// per-leg flows then name the client address of each tagged tuple.
func (m *mpquicSession) SetPathTag(tag string) { m.conn.SetPathTag(tag) }

func (m *mpquicSession) RemoteAddr() net.Addr     { return m.conn.RemoteAddr() }
func (m *mpquicSession) Context() context.Context { return m.conn.Context() }

// AnnotateResult adds the server's view of the leg: whether multipath was
// negotiated, its settings, and the connection's per-tuple counters since
// the previous leg (the client matches them to its paths), then the
// fork's congestion control.
func (m *mpquicSession) AnnotateResult(dir common.Direction, r *common.TestResult) {
	flows := m.conn.LegFlows()
	if dir != common.DirectionDownload {
		for i := range flows {
			f := &flows[i]
			f.CwndBytes, f.BytesInFlight, f.PeakCwndBytes, f.PeakBytesInFlight = 0, 0, 0, 0
		}
	}
	r.MPQUIC = &common.MPQUICInfo{
		Negotiated:  m.conn.Negotiated(),
		Scheduler:   m.opts.Scheduler,
		MaxPaths:    m.opts.MaxPaths,
		ServerFlows: flows,
	}
	annotateQUICCongestion(common.MPQUICGoModule, dir, r)
}
