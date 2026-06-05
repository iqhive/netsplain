//go:build linux

package client

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// MTU probes must set Don't-Fragment so oversize datagrams cannot succeed
// through local fragmentation.
func TestSetDontFragmentSetsStrictPMTUDiscovery(t *testing.T) {
	cases := []struct {
		network string
		laddr   *net.UDPAddr
		level   int
		opt     int
		want    int
	}{
		{"udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO},
		{"udp6", &net.UDPAddr{IP: net.IPv6loopback}, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO},
	}
	for _, tc := range cases {
		t.Run(tc.network, func(t *testing.T) {
			conn, err := net.ListenUDP(tc.network, tc.laddr)
			if err != nil {
				t.Skipf("cannot bind %s: %v", tc.network, err)
			}
			defer conn.Close()
			if err := setDontFragment(conn, tc.network); err != nil {
				t.Fatalf("setDontFragment: %v", err)
			}
			raw, err := conn.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var got int
			var gerr error
			_ = raw.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), tc.level, tc.opt) })
			if gerr != nil {
				t.Fatalf("getsockopt: %v", gerr)
			}
			if got != tc.want {
				t.Fatalf("PMTU discover mode = %d, want %d (DO)", got, tc.want)
			}
		})
	}
}

// A probe larger than the loopback MTU must be rejected by the kernel
// (EMSGSIZE), which testMTU reports as a definitive failure, not an error.
func TestTestMTURejectsOversizeProbe(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer srv.Close()
	c := NewClient("127.0.0.1", 0, 0, srv.LocalAddr().(*net.UDPAddr).Port, 0, 53, "", false, false, false, false, true, nil)
	ok, err := c.testMTU("127.0.0.1", 70000)
	if ok || err != nil {
		t.Fatalf("oversize probe: ok=%v err=%v, want false/nil", ok, err)
	}
}

// TCPI_OPT_SYN_DATA indicates data in the SYN; a plain connect must report
// "known, not used".
func TestTCPFastOpenUsedPlainConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			buf := make([]byte, 16)
			_, _ = c.Read(buf)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("x"))
	used, known := tcpFastOpenUsed(conn)
	if !known {
		t.Fatal("TCP_INFO must be readable on Linux")
	}
	if used {
		t.Fatal("a plain connect must not be reported as Fast Open")
	}
}
