//go:build linux && cgo

package client

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/iqhive/netsplain/pkg/common"
)

func decodeCaptured(t *testing.T, first gopacket.LayerType, ls ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, ls...); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), first, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
}

func icmpv4TimeExceeded(t *testing.T, from net.IP, quoted []byte) gopacket.Packet {
	t.Helper()
	ip4 := &layers.IPv4{Version: 4, TTL: 64, SrcIP: from.To4(), DstIP: testSrcIP.To4(), Protocol: layers.IPProtocolICMPv4}
	icmp4 := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeTimeExceeded, 0)}
	return decodeCaptured(t, layers.LayerTypeIPv4, ip4, icmp4, gopacket.Payload(quoted))
}

func icmpv6TimeExceeded(t *testing.T, from net.IP, quoted []byte) gopacket.Packet {
	t.Helper()
	ip6 := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: from, DstIP: testSrcIP6, NextHeader: layers.IPProtocolICMPv6}
	icmp6 := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeTimeExceeded, 0)}

	body := append(make([]byte, 4), quoted...)
	return decodeCaptured(t, layers.LayerTypeIPv6, ip6, icmp6, gopacket.Payload(body))
}

// Captured ICMP quotes with an invalid TCP data offset must be rejected without panicking.
func TestAnalyzeICMPResponseRejectsMalformedDataOffset(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 3, originalMSS: 1460}

	for _, nibble := range []byte{0, 1, 2, 3, 4} {
		quoted := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, nibble, nil))
		pkt := icmpv4TimeExceeded(t, testHopIP, quoted)

		reply, err := classifyCapturedPacket(pkt, probe)
		if err == nil || reply != nil {
			t.Errorf("data offset nibble %d: expected error and nil reply, got %+v, %v", nibble, reply, err)
		}
	}
}

// A well-formed embedded TCP header carrying an MSS option must be parsed
// into a hop result attributed to the ICMP sender.
func TestAnalyzeICMPResponseAcceptsValidPacket(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 3, originalMSS: 1460}
	quoted := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, 6, mssOption(1400)))

	reply, err := classifyCapturedPacket(icmpv4TimeExceeded(t, testHopIP, quoted), probe)
	if err != nil || reply == nil {
		t.Fatalf("expected a parsed reply, got %+v, %v", reply, err)
	}
	want := common.MSSClampHopResult{TTL: 3, HopAddress: "192.0.2.1", OriginalMSS: 1460, ReceivedMSS: 1400, Clamped: true}
	if reply.hop != want {
		t.Errorf("hop: got %+v, want %+v", reply.hop, want)
	}
	if reply.final {
		t.Error("Time Exceeded from an intermediate hop must not be final")
	}
}

// Capture ICMPv6 replies and locate the quoted IPv6 datagram after the
// four-byte unused word in the ICMPv6 payload.
func TestAnalyzeICMPResponseParsesICMPv6TimeExceeded(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP6, srcPort: 40001, dstPort: 5201, ttl: 2, originalMSS: 1440}
	quoted := buildQuotedIPv6TCP(testSrcIP6, testDstIP6, buildQuotedTCP(40001, 5201, 6, mssOption(1220)))

	reply, err := classifyCapturedPacket(icmpv6TimeExceeded(t, testHopIP6, quoted), probe)
	if err != nil || reply == nil {
		t.Fatalf("expected a parsed reply, got %+v, %v", reply, err)
	}
	want := common.MSSClampHopResult{TTL: 2, HopAddress: testHopIP6.String(), OriginalMSS: 1440, ReceivedMSS: 1220, Clamped: true}
	if reply.hop != want {
		t.Errorf("hop: got %+v, want %+v", reply.hop, want)
	}
}

// A destination SYN-ACK or RST must end the probe loop; intermediate
// routers reply with Time Exceeded.
func TestAnalyzeICMPResponseDestinationTCPReplyIsFinal(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 5, originalMSS: 1460}

	for name, tcp := range map[string]*layers.TCP{
		"SYN-ACK": {SrcPort: 5201, DstPort: 40001, SYN: true, ACK: true},
		"RST":     {SrcPort: 5201, DstPort: 40001, RST: true, ACK: true},
	} {
		t.Run(name, func(t *testing.T) {
			ip4 := &layers.IPv4{Version: 4, TTL: 64, SrcIP: testDstIP.To4(), DstIP: testSrcIP.To4(), Protocol: layers.IPProtocolTCP}
			if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
				t.Fatal(err)
			}
			reply, err := classifyCapturedPacket(decodeCaptured(t, layers.LayerTypeIPv4, ip4, tcp), probe)
			if err != nil || reply == nil || !reply.final {
				t.Fatalf("expected final reply, got %+v, %v", reply, err)
			}
			if reply.hop.HopAddress != testDstIP.String() || reply.hop.TTL != 5 {
				t.Errorf("hop: got %+v", reply.hop)
			}
		})
	}
}

// Unrelated traffic (someone else's ICMP, a TCP segment from another host)
// is ignored so the prober keeps waiting for the real reply.
func TestAnalyzeICMPResponseIgnoresUnrelatedTraffic(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 3, originalMSS: 1460}

	other := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40777, 5201, 6, mssOption(1400)))
	if reply, err := classifyCapturedPacket(icmpv4TimeExceeded(t, testHopIP, other), probe); err != nil || reply != nil {
		t.Errorf("ICMP quoting another probe: expected (nil, nil), got %+v, %v", reply, err)
	}

	ip4 := &layers.IPv4{Version: 4, TTL: 64, SrcIP: testHopIP.To4(), DstIP: testSrcIP.To4(), Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: 5201, DstPort: 40001, SYN: true, ACK: true}
	if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatal(err)
	}
	if reply, err := classifyCapturedPacket(decodeCaptured(t, layers.LayerTypeIPv4, ip4, tcp), probe); err != nil || reply != nil {
		t.Errorf("SYN-ACK from another host: expected (nil, nil), got %+v, %v", reply, err)
	}

	echo := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoReply, 0)}
	ip4 = &layers.IPv4{Version: 4, TTL: 64, SrcIP: testHopIP.To4(), DstIP: testSrcIP.To4(), Protocol: layers.IPProtocolICMPv4}
	if reply, err := classifyCapturedPacket(decodeCaptured(t, layers.LayerTypeIPv4, ip4, echo), probe); err != nil || reply != nil {
		t.Errorf("echo reply: expected (nil, nil), got %+v, %v", reply, err)
	}
}
