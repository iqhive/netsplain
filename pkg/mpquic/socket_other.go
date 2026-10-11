//go:build !linux && !darwin && !freebsd

package mpquic

import (
	"errors"
	"net"
	"net/netip"
)

// The fork has no out-of-band path on these platforms (Windows uses its
// basicConn: ReadFrom/WriteTo), so it can neither learn a datagram's local
// address nor choose a source: one local address only, and every datagram
// is counted against the bound address.
const sourceSelection = false

type batchReader interface{}

func newBatchReader(*net.UDPConn) batchReader { return nil }

func enablePacketInfo(*net.UDPConn, bool) error {
	return errors.New("receive packet info is not supported on this platform")
}

func oobSource([]byte) (netip.Addr, int) { return netip.Addr{}, 0 }

func oobDest([]byte) netip.Addr { return netip.Addr{} }

func appendSource(oob []byte, _ netip.Addr) []byte { return oob }
