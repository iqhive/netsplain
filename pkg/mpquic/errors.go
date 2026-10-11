package mpquic

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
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
