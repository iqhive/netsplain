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
