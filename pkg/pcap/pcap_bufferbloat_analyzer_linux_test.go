package pcap

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func makePacket(srcIP, dstIP net.IP, proto string, srcPort, dstPort uint16) gopacket.Packet {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{}
	var ipLayer gopacket.SerializableLayer
	switch {
	case srcIP.To4() != nil && dstIP.To4() != nil:
		ip := &layers.IPv4{
			Version:  4,
			TTL:      64,
			SrcIP:    srcIP,
			DstIP:    dstIP,
			Protocol: layers.IPProtocolTCP,
		}
		if proto == "udp" {
			ip.Protocol = layers.IPProtocolUDP
		}
		ipLayer = ip

	default:
		ip := &layers.IPv6{
			Version:    6,
			HopLimit:   64,
			SrcIP:      srcIP,
			DstIP:      dstIP,
			NextHeader: layers.IPProtocolTCP,
		}
		if proto == "udp" {
			ip.NextHeader = layers.IPProtocolUDP
		}
		ipLayer = ip
	}
	var l4 gopacket.SerializableLayer
	switch {
	case proto == "tcp":
		tcp := &layers.TCP{
			SrcPort: layers.TCPPort(srcPort),
			DstPort: layers.TCPPort(dstPort),
			Seq:     1,
		}
		_ = tcp.SetNetworkLayerForChecksum(ipLayer.(gopacket.NetworkLayer))
		l4 = tcp

	default:
		udp := &layers.UDP{
			SrcPort: layers.UDPPort(srcPort),
			DstPort: layers.UDPPort(dstPort),
		}
		_ = udp.SetNetworkLayerForChecksum(ipLayer.(gopacket.NetworkLayer))
		l4 = udp
	}
	gopacket.SerializeLayers(buf, opts, ipLayer, l4)
	data := buf.Bytes()
	return gopacket.NewPacket(data, ipLayer.LayerType(), gopacket.DecodeOptions{NoCopy: true, Lazy: true})
}

func TestBufferbloatAnalyzer_BaselineAndLoadedLoss(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201
	udpPort := 5201
	quicPort := 6121

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, udpPort, quicPort, "tcp", "tcp")

	an.StartBaseline()
	p1 := makePacket(client, server, "tcp", 40000, uint16(tcpPort))
	p2 := makePacket(server, client, "tcp", uint16(tcpPort), 40000)
	an.Observe(p1)
	an.Observe(p1)
	an.Observe(p2)
	if an.BaselineLossPct() <= 0 {
		t.Fatalf("expected baseline loss > 0, got %.2f", an.BaselineLossPct())
	}
	an.EndPhase()

	an.StartUplink()
	pu1 := makePacket(client, server, "tcp", 40001, uint16(tcpPort))
	pu2 := makePacket(server, client, "tcp", uint16(tcpPort), 40001)
	an.Observe(pu1)
	an.Observe(pu1)
	an.Observe(pu2)
	if an.UplinkLossPct() <= 0 {
		t.Fatalf("expected uplink loss > 0, got %.2f", an.UplinkLossPct())
	}
	an.EndPhase()

	an2 := NewBufferbloatLossAnalyzer(client, server, tcpPort, udpPort, quicPort, "udp", "quic")
	an2.StartDownlink()
	pd1 := makePacket(server, client, "udp", uint16(quicPort), 40002)
	pd2 := makePacket(client, server, "udp", 40002, uint16(quicPort))
	an2.Observe(pd1)
	an2.Observe(pd1)
	an2.Observe(pd2)
	if an2.DownlinkLossPct() <= 0 {
		t.Fatalf("expected downlink loss > 0, got %.2f", an2.DownlinkLossPct())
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
