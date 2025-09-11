package pcap

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestBufferbloatAnalyzer_TCPRetransmitCountsAsLoss(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")
	an.StartUplink()

	p1 := makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100)
	p1rt := makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100)
	pack := makeTCPAckPacket(server, client, uint16(tcpPort), 40001, 1100)

	an.Observe(p1)
	an.Observe(p1rt)
	an.Observe(pack)

	if an.UplinkLossPct() <= 0 {
		t.Fatalf("expected uplink loss > 0 due to retransmit, got %.2f", an.UplinkLossPct())
	}
}

func makeTCPDataPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, payloadLen int) gopacket.Packet {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}

	ip4 := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Protocol: layers.IPProtocolTCP,
	}

	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip4)
	payload := gopacket.Payload(make([]byte, payloadLen))
	_ = gopacket.SerializeLayers(buf, opts, ip4, tcp, payload)
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
}

func makeTCPAckPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, ack uint32) gopacket.Packet {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}

	ip4 := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Protocol: layers.IPProtocolTCP,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		ACK:     true,
		Ack:     ack,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip4)
	_ = gopacket.SerializeLayers(buf, opts, ip4, tcp)
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
}

func makePacket(srcIP, dstIP net.IP, proto string, srcPort, dstPort uint16) gopacket.Packet {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}

	var ip4 *layers.IPv4
	var ip6 *layers.IPv6
	var netL gopacket.NetworkLayer
	var startLayer gopacket.LayerType

	switch {
	case srcIP.To4() != nil && dstIP.To4() != nil:
		ip4 = &layers.IPv4{
			Version:  4,
			TTL:      64,
			SrcIP:    srcIP,
			DstIP:    dstIP,
			Protocol: layers.IPProtocolTCP,
		}
		if proto == "udp" {
			ip4.Protocol = layers.IPProtocolUDP
		}
		netL = ip4
		startLayer = layers.LayerTypeIPv4

	default:
		ip6 = &layers.IPv6{
			Version:    6,
			HopLimit:   64,
			SrcIP:      srcIP,
			DstIP:      dstIP,
			NextHeader: layers.IPProtocolTCP,
		}
		if proto == "udp" {
			ip6.NextHeader = layers.IPProtocolUDP
		}
		netL = ip6
		startLayer = layers.LayerTypeIPv6
	}

	switch {
	case proto == "tcp":
		tcp := &layers.TCP{
			SrcPort: layers.TCPPort(srcPort),
			DstPort: layers.TCPPort(dstPort),
			Seq:     1,
		}
		_ = tcp.SetNetworkLayerForChecksum(netL)
		switch {
		case ip4 != nil:
			_ = gopacket.SerializeLayers(buf, opts, ip4, tcp)

		default:
			_ = gopacket.SerializeLayers(buf, opts, ip6, tcp)
		}

	default:
		udp := &layers.UDP{
			SrcPort: layers.UDPPort(srcPort),
			DstPort: layers.UDPPort(dstPort),
		}
		_ = udp.SetNetworkLayerForChecksum(netL)
		switch {
		case ip4 != nil:
			_ = gopacket.SerializeLayers(buf, opts, ip4, udp)

		default:
			_ = gopacket.SerializeLayers(buf, opts, ip6, udp)
		}
	}

	data := buf.Bytes()
	return gopacket.NewPacket(data, startLayer, gopacket.DecodeOptions{NoCopy: true, Lazy: false})
}

func TestBufferbloatAnalyzer_LoadedLoss(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201
	udpPort := 5201
	quicPort := 6121

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, udpPort, quicPort, "tcp", "tcp")
	an.StartUplink()
	pu1 := makePacket(client, server, "tcp", 40001, uint16(tcpPort))
	pu2 := makePacket(server, client, "tcp", uint16(tcpPort), 40001)

	if pu1.Layer(layers.LayerTypeIPv4) == nil && pu1.Layer(layers.LayerTypeIPv6) == nil {
		t.Fatalf("pu1 missing IP layer")
	}
	if pu1.Layer(layers.LayerTypeTCP) == nil {
		t.Fatalf("pu1 missing TCP layer")
	}
	if pu2.Layer(layers.LayerTypeIPv4) == nil && pu2.Layer(layers.LayerTypeIPv6) == nil {
		t.Fatalf("pu2 missing IP layer")
	}
	if pu2.Layer(layers.LayerTypeTCP) == nil {
		t.Fatalf("pu2 missing TCP layer")
	}

	an.Observe(pu1)
	an.Observe(pu1)
	an.Observe(pu2)

	if an.ulSent == 0 && an.ulRecv == 0 {
		t.Fatalf("uplink counters not incremented: sent=%d recv=%d pct=%.2f", an.ulSent, an.ulRecv, an.UplinkLossPct())
	}
	if an.UplinkLossPct() <= 0 {
		t.Fatalf("expected uplink loss > 0, got %.2f (sent=%d recv=%d)", an.UplinkLossPct(), an.ulSent, an.ulRecv)
	}
	an.EndPhase()

	an2 := NewBufferbloatLossAnalyzer(client, server, tcpPort, udpPort, quicPort, "quic", "quic")
	an2.StartDownlink()
	pd1 := makePacket(server, client, "udp", uint16(quicPort), 40002)
	pd2 := makePacket(client, server, "udp", 40002, uint16(quicPort))

	if pd1.Layer(layers.LayerTypeIPv4) == nil && pd1.Layer(layers.LayerTypeIPv6) == nil {
		t.Fatalf("pd1 missing IP layer")
	}
	if pd1.Layer(layers.LayerTypeUDP) == nil {
		t.Fatalf("pd1 missing UDP layer")
	}

	an2.Observe(pd2)
	an2.Observe(pd2)
	an2.Observe(pd1)
	if an2.dlSent == 0 && an2.dlRecv == 0 {
		t.Fatalf("downlink counters not incremented: sent=%d recv=%d pct=%.2f", an2.dlSent, an2.dlRecv, an2.DownlinkLossPct())
	}
	if an2.DownlinkLossPct() <= 0 {
		t.Fatalf("expected downlink loss > 0, got %.2f (sent=%d recv=%d)", an2.DownlinkLossPct(), an2.dlSent, an2.dlRecv)
	}
	an2.EndPhase()
}

func TestGenerateAutoFilter_WithIP(t *testing.T) {
	f := GenerateAutoFilter(5201, 5202, 6121, "203.0.113.1", []string{"tcp", "udp", "quic"})
	if f == "" {
		t.Fatalf("expected non-empty filter")
	}
}

func TestPacketCapture_WriteAndStats(t *testing.T) {
	pc, err := NewPacketCapture(CaptureConfig{OutputFile: "test_capture.pcap"})
	if err != nil {
		t.Fatalf("new capture: %v", err)
	}
	err = pc.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	err = pc.CapturePacket([]byte{0, 1, 2}, time.Now())
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	err = pc.Stop()
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	_, _ = pcapgo.Writer{}, pc
}
