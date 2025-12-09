package common

import (
	"crypto/tls"
	"net"
	"runtime"
	"testing"
)

func TestAlignBytesToMSS(t *testing.T) {
	tests := []struct {
		in   int
		mss  int
		want int
	}{
		{1024, 1460, 1460},
		{2048, 1460, 1460},
		{4096, 1460, 2920},
		{1500, 1460, 1460},
		{64 * 1024, 1460, (64 * 1024 / 1460) * 1460},
		{64 * 1024, 1448, (64 * 1024 / 1448) * 1448},
		{0, 1460, 0},
		{1024, 0, 1024},
	}
	for _, tt := range tests {
		got := AlignBytesToMSS(tt.in, tt.mss)
		if got != tt.want {
			t.Fatalf("AlignBytesToMSS(%d,%d)=%d want %d", tt.in, tt.mss, got, tt.want)
		}
	}
}

// The socket helpers must see through a TLS wrapper to the TCP connection
// and report nothing (rather than a zero that looks like a measurement) for
// anything else.
func TestTCPSocketHelpers(t *testing.T) {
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
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	srv := <-accepted
	defer srv.Close()

	if TCPConnOf(conn) == nil {
		t.Fatal("TCPConnOf(*net.TCPConn) = nil")
	}
	wrapped := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // never handshakes; only the unwrap is under test
	if TCPConnOf(wrapped) != TCPConnOf(conn) {
		t.Fatal("TCPConnOf did not unwrap the TLS connection")
	}

	kb, ok := TCPSendBufferKB(conn)
	if !ok || kb <= 0 {
		t.Fatalf("TCPSendBufferKB = %d, %v; want a positive OS value", kb, ok)
	}
	if kb2, ok := TCPSendBufferKB(wrapped); !ok || kb2 != kb {
		t.Fatalf("TCPSendBufferKB through TLS = %d, %v; want %d", kb2, ok, kb)
	}

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	if TCPConnOf(pipeA) != nil {
		t.Fatal("TCPConnOf(net.Pipe) must be nil")
	}
	if _, ok := TCPSendBufferKB(pipeA); ok {
		t.Fatal("TCPSendBufferKB must report unknown for a non-TCP conn")
	}
	if TCPMaxSeg(pipeA) != 0 || TCPTotalRetrans(pipeA) != 0 {
		t.Fatal("MSS/retransmissions of a non-TCP conn must be 0")
	}

	mss := TCPMaxSeg(conn)
	retrans := TCPTotalRetrans(conn)
	switch {
	case runtime.GOOS == "linux":
		if mss <= 0 {
			t.Fatalf("TCPMaxSeg = %d on linux, want > 0", mss)
		}
		if retrans != 0 {
			t.Fatalf("TCPTotalRetrans = %d on an idle loopback connection", retrans)
		}

	case mss != 0 || retrans != 0:
		t.Fatalf("MSS/retransmissions must be 0 off linux, got %d/%d", mss, retrans)
	}
}
