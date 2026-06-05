//go:build windows

package server

import "net"

// enableRecvTOS is a no-op on Windows: per-packet TOS reception via
// ancillary data is not supported by this build. Failure is never reported,
// so callers degrade to "unknown" wire DSCP values.
func (s *Server) enableRecvTOS(conn *net.UDPConn, network string) error {
	return nil
}

// parseRecvTOS always reports the wire DSCP as unknown on Windows, where
// per-packet TOS reception is not available.
func parseRecvTOS(oob []byte, network string) (int, bool) {
	return 0, false
}

// oobTruncated is always false on Windows, where no ancillary data is read.
func oobTruncated(flags int) bool {
	return false
}
