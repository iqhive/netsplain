package server

import (
	"errors"
	"syscall"
)

// isPeerAbort reports whether err is the peer tearing the connection down
// (a RST seen on read, or a write after it): what a client's deliberate
// SO_LINGER 0 close of an investigation trial produces on this end.
func isPeerAbort(err error) bool {
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	for _, e := range platformAbortErrnos {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
