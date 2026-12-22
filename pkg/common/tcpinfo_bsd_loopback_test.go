//go:build darwin || freebsd

package common

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// On a real loopback connection the decoded fields must agree with what
// the transfer did and with the socket's own TCP_MAXSEG. A wrong offset in
// tcpinfo_bsd.go shows up here.
func TestReadTCPKernelStatsBSDLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const payload = 4 << 20
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	defer server.Close()

	done := make(chan error, 1)
	go func() {
		_, err := io.CopyN(io.Discard, server, payload)
		done <- err
	}()
	if _, err := client.Write(make([]byte, payload)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	sent, ok := ReadTCPKernelStats(client)
	if !ok {
		t.Fatal("no stats for the sending end")
	}
	recv, ok := ReadTCPKernelStats(server)
	if !ok {
		t.Fatal("no stats for the receiving end")
	}
	t.Logf("sender:   %+v", *sent)
	t.Logf("receiver: %+v", *recv)

	raw, err := client.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var maxseg int
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		maxseg, gerr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG)
	}); err != nil || gerr != nil {
		t.Fatal(err, gerr)
	}
	if int(sent.SndMSS) != maxseg {
		t.Errorf("sender MSS %d, TCP_MAXSEG says %d", sent.SndMSS, maxseg)
	}

	for name, st := range map[string]*TCPKernelStats{"sender": sent, "receiver": recv} {
		if st.Source == "" || !st.NoRTOCounts || st.SegmentCounts() {
			t.Errorf("%s: source/unknown markers %+v", name, *st)
		}
		if st.State != 1 {
			t.Errorf("%s: state %d, want 1 (established)", name, st.State)
		}
		if st.SndMSS < 536 || st.SndMSS > 65535 {
			t.Errorf("%s: MSS %d", name, st.SndMSS)
		}
		if st.SndCwnd == 0 || st.SndWnd == 0 || st.RcvWnd == 0 {
			t.Errorf("%s: cwnd %d, windows %d/%d, want all set", name, st.SndCwnd, st.SndWnd, st.RcvWnd)
		}
		if st.RTTUs > 10_000_000 || st.RTOUs > 100_000_000 {
			t.Errorf("%s: RTT %d us, RTO %d us on loopback", name, st.RTTUs, st.RTOUs)
		}
		if st.SYNData || st.FastOpenClientFail != FastOpenFailNone {
			t.Errorf("%s: Fast Open outcome on a plain connection: %+v", name, *st)
		}
	}
	if sent.SndWScale != recv.RcvWScale || sent.RcvWScale != recv.SndWScale {
		t.Errorf("window scales disagree: sender %d/%d, receiver %d/%d", sent.SndWScale, sent.RcvWScale, recv.SndWScale, recv.RcvWScale)
	}
	if !sent.NoByteCounts {
		// Both directions count retransmitted and duplicate bytes too.
		if sent.BytesSent < payload || sent.BytesSent > 2*payload {
			t.Errorf("sender BytesSent %d, want at least %d", sent.BytesSent, payload)
		}
		if recv.BytesReceived < payload || recv.BytesReceived > 2*payload {
			t.Errorf("receiver BytesReceived %d, want at least %d", recv.BytesReceived, payload)
		}
		if sent.BytesReceived != 0 || recv.BytesSent != 0 {
			t.Errorf("reverse direction counted %d / %d bytes, want none", sent.BytesReceived, recv.BytesSent)
		}
	}

	if _, ok := ReadTCPKernelStats(tls.Client(client, &tls.Config{InsecureSkipVerify: true})); !ok {
		t.Error("no stats through a TLS connection")
	}

	// Half-closing moves the two ends to states BSD and Linux number
	// differently.
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, server); err != nil {
		t.Fatal(err)
	}
	for _, end := range []struct {
		name string
		conn net.Conn
		want uint8
	}{{"sender (FIN_WAIT_2)", client, 5}, {"receiver (CLOSE_WAIT)", server, 8}} {
		var st *TCPKernelStats
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if st, ok = ReadTCPKernelStats(end.conn); ok && st.State == end.want {
				break
			}
		}
		if st == nil || st.State != end.want {
			t.Errorf("%s: %+v, want state %d", end.name, st, end.want)
		}
	}
}
