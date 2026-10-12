package mpquic

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"

	mpq "github.com/qoke/mp-quic-go"

	"github.com/iqhive/netsplain/pkg/common"
)

// ErrorKind classifies why an MP-QUIC dial failed, so the caller can name
// the cause instead of passing on a QUIC transport error. A closed port and
// a peer speaking another protocol are only visible as a handshake timeout
// or a TLS alert.
type ErrorKind int

const (
	ErrOther ErrorKind = iota

	ErrProtocolMismatch

	ErrNoReply

	ErrPlatform

	ErrLocalAddr
)

// LocalAddrError names a client local address that cannot carry a path:
// binding it failed (it is not an address of this host: a typo, an
// interface that is down, a changed lease) or sending from it failed (no
// route from that source, such as a policy route whose uplink is down).
// The fork treats a send error as fatal for the whole connection, so
// without the address in the message a bad secondary address reads like
// a server or firewall problem.
type LocalAddrError struct {
	Addr netip.Addr
	// Op is "bind" or "send".
	Op  string
	Err error
}

func (e *LocalAddrError) Error() string {
	return fmt.Sprintf("local address %s: %s", e.Addr, e.Reason())
}

func (e *LocalAddrError) Unwrap() error { return e.Err }

// Reason says why the address is unusable, without the address.
func (e *LocalAddrError) Reason() string {
	detail := e.Err.Error()
	var serr *os.SyscallError
	if errors.As(e.Err, &serr) {
		detail = serr.Error()
	}
	if e.Op == "send" {
		return fmt.Sprintf("cannot reach the server from it (%s)", detail)
	}
	return fmt.Sprintf("not usable on this host (%s)", detail)
}

// cryptoErrorNoALPN is TLS alert 120 (no_application_protocol) carried as
// a QUIC CRYPTO_ERROR (0x100 + alert).
const cryptoErrorNoALPN = mpq.TransportErrorCode(0x100 + 120)

// Classify maps transport and local errors to diagnostic categories.
func Classify(err error) ErrorKind {
	if err == nil {
		return ErrOther
	}
	if errors.Is(err, common.ErrMPQUICMultiAddrUnsupported) {
		return ErrPlatform
	}
	var le *LocalAddrError
	if errors.As(err, &le) {
		return ErrLocalAddr
	}
	var te *mpq.TransportError
	if errors.As(err, &te) && te.Remote && te.ErrorCode == cryptoErrorNoALPN {
		return ErrProtocolMismatch
	}
	var ie *mpq.IdleTimeoutError
	var he *mpq.HandshakeTimeoutError
	if errors.As(err, &ie) || errors.As(err, &he) || errors.Is(err, errHandshakeBound) {
		return ErrNoReply
	}
	return ErrOther
}

// errHandshakeBound marks a dial ended by Dial's own handshake deadline
// (a safety net just beyond the library's handshake idle timeout).
var errHandshakeBound = errors.New("MP-QUIC handshake deadline exceeded")

// dialError keeps the library's error while letting Classify see a dial
// that ran into Dial's own deadline rather than the caller's.
type dialError struct {
	err   error
	bound bool
}

func (e *dialError) Error() string { return e.err.Error() }

func (e *dialError) Unwrap() []error {
	if e.bound {
		return []error{e.err, errHandshakeBound}
	}
	return []error{e.err}
}

// wrapDialError wraps a dial failure, noting when the handshake deadline
// (not the caller's context) ended it.
func wrapDialError(err error, parent, dialCtx context.Context) error {
	bound := parent.Err() == nil && errors.Is(dialCtx.Err(), context.DeadlineExceeded)
	return &dialError{err: err, bound: bound}
}
