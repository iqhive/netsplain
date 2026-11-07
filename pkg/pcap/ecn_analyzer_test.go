package pcap

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// buildIPv4Packet builds a real IPv4/UDP packet with the given TOS octet.
func buildIPv4Packet(tos uint8) gopacket.Packet {
	ip := &layers.IPv4{
		Version:  4,
		TOS:      tos,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    []byte{10, 0, 0, 1},
		DstIP:    []byte{10, 0, 0, 2},
	}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 5201}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	_ = gopacket.SerializeLayers(buf, opts, ip, udp, gopacket.Payload([]byte("ecn")))
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.NoCopy)
}

// buildIPv6Packet builds a real IPv6/UDP packet with the given Traffic Class.
func buildIPv6Packet(tc uint8) gopacket.Packet {
	ip := &layers.IPv6{
		Version:      6,
		TrafficClass: tc,
		HopLimit:     64,
		NextHeader:   layers.IPProtocolUDP,
		SrcIP:        []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		DstIP:        []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
	}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 5201}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	_ = gopacket.SerializeLayers(buf, opts, ip, udp, gopacket.Payload([]byte("ecn")))
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv6, gopacket.NoCopy)
}

// TestECNAnalyzerCodepoints checks each RFC 3168 codepoint separately:
// 01 is ECT(1), 10 is ECT(0), 11 is CE and 00 is Not-ECT.
func TestECNAnalyzerCodepoints(t *testing.T) {
	cases := []struct {
		name string
		ecn  uint8
		want ECNStats
	}{
		{"not-ect", 0x00, ECNStats{}},
		{"ect1", 0x01, ECNStats{ECT1: 1}},
		{"ect0", 0x02, ECNStats{ECT0: 1}},
		{"ce", 0x03, ECNStats{CE: 1}},
	}

	for _, tc := range cases {
		for _, fam := range []struct {
			name  string
			build func(uint8) gopacket.Packet
			layer gopacket.LayerType
		}{
			{"ipv4", buildIPv4Packet, layers.LayerTypeIPv4},
			{"ipv6", buildIPv6Packet, layers.LayerTypeIPv6},
		} {
			t.Run(fam.name+"/"+tc.name, func(t *testing.T) {
				pkt := fam.build(tc.ecn)
				if pkt.Layer(fam.layer) == nil || pkt.Layer(layers.LayerTypeUDP) == nil {
					t.Fatalf("built packet is missing its IP or UDP layer: %v", pkt.ErrorLayer())
				}
				var a ECNAnalyzer
				a.Observe(pkt)
				if got := a.Stats(); got != tc.want {
					t.Fatalf("ECN codepoint %02b: got %+v, want %+v", tc.ecn, got, tc.want)
				}
			})
		}
	}
}

// The DSCP bits above the ECN field must not influence the ECN tally.
func TestECNAnalyzerIgnoresDSCPBits(t *testing.T) {
	var a ECNAnalyzer

	a.Observe(buildIPv4Packet(46<<2 | 0x01))
	a.Observe(buildIPv6Packet(46<<2 | 0x02))
	a.Observe(buildIPv4Packet(46<<2 | 0x03))
	a.Observe(buildIPv6Packet(46 << 2))

	want := ECNStats{ECT1: 1, ECT0: 1, CE: 1}
	if got := a.Stats(); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestECNAnalyzerCounts(t *testing.T) {
	var a ECNAnalyzer

	a.Observe(buildIPv4Packet(0x01))
	a.Observe(buildIPv4Packet(0x02))
	a.Observe(buildIPv4Packet(0x03))

	a.Observe(buildIPv6Packet(0x01))
	a.Observe(buildIPv6Packet(0x02))
	a.Observe(buildIPv6Packet(0x03))

	a.Observe(nil)

	want := ECNStats{ECT0: 2, ECT1: 2, CE: 2}
	if got := a.Stats(); got != want {
		t.Fatalf("unexpected ECN stats: got %+v, want %+v", got, want)
	}
}
