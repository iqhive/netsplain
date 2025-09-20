//go:build linux

package pcap

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func buildIPv4Packet(tos uint8) gopacket.Packet {
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TOS:      tos,
		Length:   20,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    []byte{10, 0, 0, 1},
		DstIP:    []byte{10, 0, 0, 2},
	}
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, ip)
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.NoCopy)
}

func buildIPv6Packet(tc uint8) gopacket.Packet {
	ip := &layers.IPv6{
		Version:      6,
		TrafficClass: tc,
		HopLimit:     64,
		NextHeader:   layers.IPProtocolTCP,
		SrcIP:        []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		DstIP:        []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
	}
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, ip)
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv6, gopacket.NoCopy)
}

func TestECNAnalyzerCounts(t *testing.T) {
	var a ECNAnalyzer

	a.Observe(buildIPv4Packet(0x01))
	a.Observe(buildIPv4Packet(0x02))
	a.Observe(buildIPv4Packet(0x03))

	a.Observe(buildIPv6Packet(0x01))
	a.Observe(buildIPv6Packet(0x02))
	a.Observe(buildIPv6Packet(0x03))

	s := a.Stats()
	if s.ECT0 != 2 || s.ECT1 != 2 || s.CE != 2 {
		t.Fatalf("unexpected ECN stats: %+v", s)
	}
}
