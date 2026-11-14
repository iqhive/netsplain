package client

import "testing"

// Windows reports its loopback MTU as 0xFFFFFFFF ("no limit"), which
// net.Interface carries as -1: that bound is the IP maximum, not -1, which
// made discovery search 576 to -1 and find nothing.
func TestInterfaceMTULimit(t *testing.T) {
	for _, tc := range []struct{ mtu, want int }{
		{-1, maxProbeMTU},
		{0, maxProbeMTU},
		{1500, 1500},
		{65536, maxProbeMTU},
	} {
		if got := interfaceMTULimit(tc.mtu); got != tc.want {
			t.Errorf("interfaceMTULimit(%d) = %d, want %d", tc.mtu, got, tc.want)
		}
	}
}
