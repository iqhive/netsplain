//go:build windows

package common

import (
	"io"
	"net"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestReadTCPKernelStatsWindowsLoopback(t *testing.T) {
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

	raw, err := client.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	answered := 0
	_ = raw.Control(func(fd uintptr) {
		for version := 0; version <= 2; version++ {
			in := uint32(version)
			var buf [sioTCPInfoV2Size]byte
			var n uint32
			size := uint32(sioTCPInfoSize(version))
			err := windows.WSAIoctl(windows.Handle(fd), sioTCPInfo, (*byte)(unsafe.Pointer(&in)), 4, &buf[0], size, &n, nil, 0)
			t.Logf("TCP_INFO_v%d: %d bytes returned for a %d-byte buffer, err %v", version, n, size, err)
			if err != nil {
				continue
			}
			answered++
			if n != size {
				t.Errorf("TCP_INFO_v%d returned %d bytes, the decoder expects %d", version, n, size)
			}
		}
	})
	if answered == 0 {
		t.Fatal("SIO_TCP_INFO answered no version")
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
	for name, st := range map[string]*TCPKernelStats{"sender": sent, "receiver": recv} {
		if !strings.HasPrefix(st.Source, "SIO_TCP_INFO v") || !st.NoSYNData || !st.NoRTOCounts {
			t.Errorf("%s: source/unknown markers %q %v %v", name, st.Source, st.NoSYNData, st.NoRTOCounts)
		}
		if st.State != 1 {
			t.Errorf("%s: state %d, want 1 (established)", name, st.State)
		}
		if st.SndMSS < 536 || st.SndMSS > 65535 {
			t.Errorf("%s: MSS %d", name, st.SndMSS)
		}
		if st.RcvWnd == 0 {
			t.Errorf("%s: receive window 0", name)
		}
	}
	if sent.BytesSent < payload || sent.BytesSent > payload+64<<10 {
		t.Errorf("sender BytesSent %d, want about %d", sent.BytesSent, payload)
	}
	if recv.BytesReceived < payload || recv.BytesReceived > payload+64<<10 {
		t.Errorf("receiver BytesReceived %d, want about %d", recv.BytesReceived, payload)
	}
	if sent.BytesReceived > 64<<10 || recv.BytesSent > 64<<10 {
		t.Errorf("reverse direction counted %d / %d bytes, want almost none", sent.BytesReceived, recv.BytesSent)
	}
	if sent.BytesRetrans != 0 || sent.TimeoutEpisodes != 0 {
		t.Errorf("loopback sender retransmitted: %+v", *sent)
	}
}
