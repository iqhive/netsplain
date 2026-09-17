//go:build linux

package common

import (
	"crypto/tls"
	"net"
	"testing"
)

// TestReadTCPKernelStatsLoopback checks the TCP_INFO reader on a real
// loopback connection, including the window-scale nibbles that live in
// x/sys's padding bytes: Linux always offers window scaling on loopback,
// so both scales are non-zero on an established connection.
func TestReadTCPKernelStatsLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
		close(accepted)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if srv := <-accepted; srv != nil {
		defer srv.Close()
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}

	st, ok := ReadTCPKernelStats(conn)
	if !ok || st == nil {
		t.Fatal("ReadTCPKernelStats failed on a TCP connection")
	}
	if st.State != 1 {
		t.Errorf("state = %d, want 1 (ESTABLISHED)", st.State)
	}
	if st.SndWScale == 0 || st.RcvWScale == 0 {
		t.Errorf("window scales not decoded: snd=%d rcv=%d", st.SndWScale, st.RcvWScale)
	}
	if st.SYNData {
		t.Error("a plain connect must not report SYN data")
	}
	// A TLS wrapper is unwrapped to its TCP connection.
	if _, ok := ReadTCPKernelStats(tls.Client(conn, &tls.Config{InsecureSkipVerify: true})); !ok {
		t.Error("TLS-wrapped connection not unwrapped")
	}
	if _, ok := ReadTCPKernelStats(nil); ok {
		t.Error("nil conn must report ok=false")
	}
}
