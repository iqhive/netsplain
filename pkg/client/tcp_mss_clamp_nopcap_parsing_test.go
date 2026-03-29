//go:build !linux

package client

import (
	"net"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/iqhive/netsplain/pkg/common"
)

// Reject an embedded TCP data offset below 20 bytes without a slice-bounds
// panic.
func TestParseICMPResponseRawSocketRejectsMalformedDataOffset(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 3, originalMSS: 1460}

	for _, nibble := range []byte{0, 1, 2, 3, 4} {
		quoted := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, nibble, nil))
		data := marshalICMP(t, ipv4.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: quoted})

		reply, err := parseICMPResponseRawSocket(data, &net.IPAddr{IP: testHopIP}, icmpv4Protocol, probe)
		if err == nil || reply != nil {
			t.Errorf("data offset nibble %d: expected error and nil reply, got %+v, %v", nibble, reply, err)
		}
	}
}

// A valid embedded TCP header carrying an MSS option must parse into a hop
// result attributed to the ICMP sender.
func TestParseICMPResponseRawSocketAcceptsValidPacket(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 3, originalMSS: 1460}
	quoted := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, 6, mssOption(1400)))
	data := marshalICMP(t, ipv4.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: quoted})

	reply, err := parseICMPResponseRawSocket(data, &net.IPAddr{IP: testHopIP}, icmpv4Protocol, probe)
	if err != nil || reply == nil {
		t.Fatalf("expected valid packet to parse, got %+v, %v", reply, err)
	}
	want := common.MSSClampHopResult{TTL: 3, HopAddress: "192.0.2.1", OriginalMSS: 1460, ReceivedMSS: 1400, Clamped: true}
	if reply.hop != want {
		t.Errorf("hop: got %+v, want %+v", reply.hop, want)
	}
	if reply.final {
		t.Error("Time Exceeded from an intermediate hop must not be final")
	}
}

// ICMPv6 parsing must use IP protocol number 58.
func TestParseICMPResponseRawSocketParsesICMPv6(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP6, srcPort: 40001, dstPort: 5201, ttl: 2, originalMSS: 1440}
	quoted := buildQuotedIPv6TCP(testSrcIP6, testDstIP6, buildQuotedTCP(40001, 5201, 6, mssOption(1220)))
	data := marshalICMP(t, ipv6.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: quoted})

	reply, err := parseICMPResponseRawSocket(data, &net.IPAddr{IP: testHopIP6}, icmpv6Protocol, probe)
	if err != nil || reply == nil {
		t.Fatalf("expected ICMPv6 reply to parse, got %+v, %v", reply, err)
	}
	if reply.hop.ReceivedMSS != 1220 || !reply.hop.Clamped || reply.hop.HopAddress != testHopIP6.String() {
		t.Errorf("hop: got %+v", reply.hop)
	}
}

// An ICMP error from the destination itself proves the probe arrived.
func TestParseICMPResponseRawSocketDestinationErrorIsFinal(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 4, originalMSS: 1460}
	quoted := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, 6, mssOption(1460)))
	data := marshalICMP(t, ipv4.ICMPTypeDestinationUnreachable, &icmp.DstUnreach{Data: quoted})

	reply, err := parseICMPResponseRawSocket(data, &net.IPAddr{IP: testDstIP}, icmpv4Protocol, probe)
	if err != nil || reply == nil || !reply.final {
		t.Fatalf("expected final reply, got %+v, %v", reply, err)
	}
}

func TestIPFromAddr(t *testing.T) {
	if ip := ipFromAddr(&net.IPAddr{IP: testHopIP}); !ip.Equal(testHopIP) {
		t.Errorf("IPAddr: got %v", ip)
	}
	if ip := ipFromAddr(&net.UDPAddr{IP: testHopIP, Port: 1}); ip != nil {
		t.Errorf("non-IP address with port must not parse, got %v", ip)
	}
}
