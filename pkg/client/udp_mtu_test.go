package client

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestMaxUDPPayloadForMTU(t *testing.T) {
	cases := []struct {
		name string
		mtu  int
		ipv6 bool
		want int
	}{
		{"1420 tunnel, IPv4", 1420, false, 1392},
		{"1500 ethernet, IPv4", 1500, false, 1472},
		{"1420 tunnel, IPv6", 1420, true, 1372},
		{"1500 ethernet, IPv6", 1500, true, 1452},
		{"unknown MTU means no constraint", 0, false, 0},
		{"negative MTU means no constraint", -1, false, 0},
		{"MTU too small to carry the test header", 40, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := maxUDPPayloadForMTU(tc.mtu, tc.ipv6); got != tc.want {
				t.Fatalf("maxUDPPayloadForMTU(%d, ipv6=%v) = %d, want %d", tc.mtu, tc.ipv6, got, tc.want)
			}
		})
	}
}

// A payload sized to the returned limit must fit the MTU exactly, with the
// IP and UDP headers accounted for and nothing left over.
func TestMaxUDPPayloadForMTUFitsExactly(t *testing.T) {
	for _, mtu := range []int{576, 1280, 1420, 1500, 9000} {
		if got := maxUDPPayloadForMTU(mtu, false); got+ipv4HeaderBytes+udpHeaderBytes != mtu {
			t.Errorf("IPv4 MTU %d: payload %d plus headers is %d, want %d", mtu, got, got+ipv4HeaderBytes+udpHeaderBytes, mtu)
		}
		if got := maxUDPPayloadForMTU(mtu, true); got+ipv6HeaderBytes+udpHeaderBytes != mtu {
			t.Errorf("IPv6 MTU %d: payload %d plus headers is %d, want %d", mtu, got, got+ipv6HeaderBytes+udpHeaderBytes, mtu)
		}
	}
}

func TestPathMTUForPrefersMeasuredOverHint(t *testing.T) {
	if got := pathMTUFor(&common.TestRequest{MTU: 1420, MTUHint: 1500}); got != 1420 {
		t.Fatalf("pathMTUFor = %d, want the measured 1420 over the 1500 hint", got)
	}
	if got := pathMTUFor(&common.TestRequest{MTUHint: 1500}); got != 1500 {
		t.Fatalf("pathMTUFor = %d, want the 1500 hint when nothing was measured", got)
	}
	if got := pathMTUFor(&common.TestRequest{}); got != 0 {
		t.Fatalf("pathMTUFor = %d, want 0 when the path MTU is unknown", got)
	}
}

// The MTU must reach the request, or the clamp above can never apply: the
// CLI discovers the path MTU and then hands it to the UDP test.
func TestWithUDPParamsCarriesMTU(t *testing.T) {
	tr := (&common.TestRequest{}).WithUDPParams(common.UDPTestParams{MTU: 1420})
	if tr.MTU != 1420 {
		t.Fatalf("TestRequest.MTU = %d, want 1420", tr.MTU)
	}

	tr = (&common.TestRequest{MTU: 1420}).WithUDPParams(common.UDPTestParams{})
	if tr.MTU != 1420 {
		t.Fatalf("TestRequest.MTU = %d, want the existing 1420 preserved", tr.MTU)
	}
}
