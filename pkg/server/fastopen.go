package server

import "errors"

// errNotTCPListener is returned when the listener is not a plain
// *net.TCPListener (for example a tls.Listener wrapper), so the socket
// option could not be applied. Callers must wrap the TLS listener around a
// TCP listener they enabled first.
var errNotTCPListener = errors.New("listener is not a TCP listener")
