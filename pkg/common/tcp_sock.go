package common

import "net"

// TCPConnOf unwraps the TCP connection behind a plain or TLS net.Conn (or
// any wrapper exposing NetConn), or returns nil.
func TCPConnOf(conn net.Conn) *net.TCPConn {
	switch c := conn.(type) {
	case *net.TCPConn:
		return c
	case interface{ NetConn() net.Conn }:
		tc, _ := c.NetConn().(*net.TCPConn)
		return tc
	}
	return nil
}

// AlignBytesToMSS rounds a write size down to a whole number of segments
// (never below one), so a write does not end in a runt segment; an unknown
// MSS leaves the size alone.
func AlignBytesToMSS(sz int, mss int) int {
	if mss <= 0 || sz <= 0 {
		return sz
	}
	if sz < mss {
		return mss
	}
	return (sz / mss) * mss
}

// TCPSendBufferKB reports the socket send buffer (SO_SNDBUF) actually in
// effect for conn, in KB. ok is false when conn is not a TCP connection or
// the OS query failed. Reading it back from the kernel, rather than trusting
// what --tcp-buffer asked for, is what lets a report show the OS default when
// none was requested: the kernel also doubles a requested value and clamps it
// to its maximum, so the value in effect can differ from the request either
// way.
func TCPSendBufferKB(conn net.Conn) (kb int, ok bool) {
	tc := TCPConnOf(conn)
	if tc == nil {
		return 0, false
	}
	bytes, ok := tcpSendBufferBytes(tc)
	if !ok {
		return 0, false
	}
	return bytes / 1024, true
}
