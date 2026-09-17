//go:build !linux

package server

import (
	"errors"
	"net"
)

// errSaveSYNUnsupported: only Linux can save a connection's SYN headers
// (TCP_SAVE_SYN / TCP_SAVED_SYN).
var errSaveSYNUnsupported = errors.New("saving the client SYN is only supported on Linux")

// enableSaveSYN is unavailable on this platform; ServerConnInfo.SYN stays
// nil and the probe reply does not advertise the saved-syn capability.
func enableSaveSYN(listener net.Listener) error {
	return errSaveSYNUnsupported
}

// readSavedSYN has nothing to read on this platform.
func readSavedSYN(conn net.Conn) []byte {
	return nil
}
