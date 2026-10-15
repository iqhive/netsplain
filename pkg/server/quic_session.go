package server

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

// quicStream is the part of a QUIC stream the session handlers use. Both
// quic-go's *quic.Stream and mp-quic-go's *Stream satisfy it (their
// StreamID methods return different types, so it is left out), which lets
// the standard QUIC listener and the MP-QUIC listener share one
// implementation of the echo, sink and framed throughput protocols.
type quicStream interface {
	io.Reader
	io.Writer
	io.Closer
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// quicSession is an accepted QUIC connection of either library. It is a
// comparable value (an adapter around the library's connection pointer)
// so the tracked-session set can key on it.
type quicSession interface {
	AcceptStream(ctx context.Context) (quicStream, error)
	// CloseWithError closes the connection with an application error code.
	CloseWithError(code uint64, reason string) error
	RemoteAddr() net.Addr
	// Context is done when the connection is closed.
	Context() context.Context
	// AnnotateResult fills the transport-specific fields of a result frame
	// the throughput handler is about to send: congestion control, and the
	// MP-QUIC path report. dir is the leg the result describes. It is called
	// once per leg, in order (upload, then download), right before that
	// leg's result frame is written, so per-leg deltas run from the previous
	// call (or from the start of the session).
	AnnotateResult(dir common.Direction, r *common.TestResult)
}

// quicGoSession adapts a quic-go connection (the standard QUIC listener).
type quicGoSession struct {
	conn *quic.Conn
}

func (s quicGoSession) AcceptStream(ctx context.Context) (quicStream, error) {
	st, err := s.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (s quicGoSession) CloseWithError(code uint64, reason string) error {
	return s.conn.CloseWithError(quic.ApplicationErrorCode(code), reason)
}

func (s quicGoSession) RemoteAddr() net.Addr     { return s.conn.RemoteAddr() }
func (s quicGoSession) Context() context.Context { return s.conn.Context() }

func (s quicGoSession) AnnotateResult(dir common.Direction, r *common.TestResult) {
	annotateQUICCongestion(common.QUICGoModule, dir, r)
}
