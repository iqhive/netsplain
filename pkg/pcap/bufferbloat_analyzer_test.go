package pcap

import (
	"math"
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
	if an.ulRT == 0 {
		t.Fatalf("expected retransmission counter to be incremented, got ulRT=%d", an.ulRT)
	}
}

// Baseline TCP retransmissions must contribute to the loss estimate.
func TestBufferbloatAnalyzer_BaselineTCPRetransmitCountsAsLoss(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")
	an.StartBaseline()

	p1 := makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100)
	p1rt := makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100)

	an.Observe(p1)
	an.Observe(p1rt)

	if an.baseRT == 0 {
		t.Fatalf("expected baseline retransmission counter to be incremented, got baseRT=%d", an.baseRT)
	}
	if an.BaselineLossPct() <= 0 {
		t.Fatalf("expected baseline loss > 0 due to retransmit, got %.2f", an.BaselineLossPct())
	}
}

// TCP retransmissions on flows that are not part of the measured test must
// not count as loss.
func TestBufferbloatAnalyzer_IgnoresUnrelatedFlows(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")
	an.StartBaseline()

	other1 := makeTCPDataPacket(net.ParseIP("192.0.2.50"), net.ParseIP("192.0.2.60"), 55555, 443, 100, 100)
	other2 := makeTCPDataPacket(net.ParseIP("192.0.2.50"), net.ParseIP("192.0.2.60"), 55555, 443, 100, 100)

	an.Observe(other1)
	an.Observe(other2)

	if an.BaselineLossPct() != 0 {
		t.Fatalf("unrelated flow retransmissions must not count as loss, got %.2f", an.BaselineLossPct())
	}
	if an.baseData != 0 {
		t.Fatalf("unrelated flow packets must not inflate counters, got baseData=%d", an.baseData)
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

// Loaded-phase TCP loss uses retransmissions among data segments in the
// offered direction. Packet-count asymmetry alone is not loss. A one-sided
// capture reports zero for UDP/QUIC loss because it cannot measure
// delivery.
func TestBufferbloatAnalyzer_LoadedLoss(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201
	udpPort := 5201
	quicPort := 6121

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, udpPort, quicPort, "tcp", "tcp")
	an.StartUplink()
	empty := makePacket(client, server, "tcp", 40001, uint16(tcpPort))
	data := makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100)
	dataRT := makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100)
	ack := makeTCPAckPacket(server, client, uint16(tcpPort), 40001, 1100)

	if data.Layer(layers.LayerTypeIPv4) == nil || data.Layer(layers.LayerTypeTCP) == nil {
		t.Fatalf("data packet missing IP or TCP layer")
	}

	an.Observe(empty)
	an.Observe(data)
	an.Observe(dataRT)
	an.Observe(ack)

	if an.ulData != 2 || an.ulRT != 1 {
		t.Fatalf("uplink counters: data=%d rt=%d, want data=2 rt=1", an.ulData, an.ulRT)
	}
	if got := an.UplinkLossPct(); got != 50 {
		t.Fatalf("expected uplink loss 50%% (1 retransmit of 2 data segments), got %.2f", got)
	}
	an.EndPhase()

	an2 := NewBufferbloatLossAnalyzer(client, server, tcpPort, udpPort, quicPort, "quic", "quic")
	an2.StartDownlink()
	pd1 := makePacket(server, client, "udp", uint16(quicPort), 40002)
	pd2 := makePacket(client, server, "udp", 40002, uint16(quicPort))

	if pd1.Layer(layers.LayerTypeIPv4) == nil || pd1.Layer(layers.LayerTypeUDP) == nil {
		t.Fatalf("pd1 missing IP or UDP layer")
	}

	an2.Observe(pd1)
	an2.Observe(pd1)
	an2.Observe(pd2)
	if got := an2.DownlinkLossPct(); got != 0 {
		t.Fatalf("QUIC downlink asymmetry must not be reported as loss, got %.2f", got)
	}
	if an2.dlData != 0 || an2.dlRT != 0 {
		t.Fatalf("UDP/QUIC packets must not feed the TCP counters: data=%d rt=%d", an2.dlData, an2.dlRT)
	}
	an2.EndPhase()
}

// N in-order data segments must give zero loss; one retransmission among N
// segments must give exactly 100/N percent.
func TestBufferbloatAnalyzer_InOrderSegmentsAreNotLoss(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201
	const n = 20
	const payload = 100

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")
	an.StartUplink()

	seq := uint32(1000)
	for i := 0; i < n; i++ {
		an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, payload))
		seq += payload
	}
	if an.ulData != n || an.ulRT != 0 {
		t.Fatalf("after %d in-order segments: data=%d rt=%d, want data=%d rt=0", n, an.ulData, an.ulRT, n)
	}
	if got := an.UplinkLossPct(); got != 0 {
		t.Fatalf("%d in-order segments must give 0%% loss, got %.2f", n, got)
	}
	an.EndPhase()

	an = NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")
	an.StartUplink()
	seq = 1000
	for i := 0; i < n-1; i++ {
		an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, payload))
		seq += payload
	}
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq-payload, payload))

	if an.ulData != n || an.ulRT != 1 {
		t.Fatalf("one retransmit among %d segments: data=%d rt=%d, want data=%d rt=1", n, an.ulData, an.ulRT, n)
	}
	want := 100.0 / float64(n)
	if got := an.UplinkLossPct(); math.Abs(got-want) > 1e-9 {
		t.Fatalf("one retransmit among %d segments must give %.4f%% loss, got %.4f", n, want, got)
	}
}

// A retransmission burst (several already-sent segments resent in order)
// must be counted in full: the expected sequence must not move backwards
// when a retransmission is seen.
func TestBufferbloatAnalyzer_RetransmitBurstCountedInFull(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")
	an.StartUplink()

	for _, seq := range []uint32{1000, 1100, 1200} {
		an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, 100))
	}
	for _, seq := range []uint32{1000, 1100, 1200} {
		an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, 100))
	}

	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1300, 100))

	if an.ulData != 7 || an.ulRT != 3 {
		t.Fatalf("data=%d rt=%d, want data=7 rt=3", an.ulData, an.ulRT)
	}
}

// Sequence numbers wrap modulo 2^32: a segment whose sequence is "far below"
// the expected value (more than 2^31 behind) is the continuation past the
// wrap, not a retransmission, while a segment just below it still is one.
func TestBufferbloatAnalyzer_SeqWraparound(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")
	an.StartUplink()

	const payload = 100
	seq := uint32(0xFFFFFFFF - 150)
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, payload))
	seq += payload
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, payload))
	seq += payload
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, payload))
	seq += payload
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), seq, payload))

	if an.ulData != 4 || an.ulRT != 0 {
		t.Fatalf("in-order segments across the wrap: data=%d rt=%d, want data=4 rt=0", an.ulData, an.ulRT)
	}

	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 0xFFFFFFFF-50, payload))
	if an.ulRT != 1 {
		t.Fatalf("retransmission across the wrap not detected: rt=%d", an.ulRT)
	}
}

// Each loaded phase only counts data segments in its offered direction:
// uplink counts C2S, downlink counts S2C. Segments in the other direction
// (and empty ACKs) must not enter the ratio.
func TestBufferbloatAnalyzer_PhaseDirection(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	tcpPort := 5201

	an := NewBufferbloatLossAnalyzer(client, server, tcpPort, 0, 0, "tcp", "tcp")

	an.StartDownlink()
	an.Observe(makeTCPDataPacket(server, client, uint16(tcpPort), 40001, 5000, 100))
	an.Observe(makeTCPDataPacket(server, client, uint16(tcpPort), 40001, 5000, 100))
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100))
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1000, 100))
	an.Observe(makeTCPAckPacket(client, server, 40001, uint16(tcpPort), 5100))
	an.EndPhase()

	if an.dlData != 2 || an.dlRT != 1 {
		t.Fatalf("downlink counters: data=%d rt=%d, want data=2 rt=1", an.dlData, an.dlRT)
	}
	if an.ulData != 0 || an.ulRT != 0 {
		t.Fatalf("downlink phase must not touch uplink counters: data=%d rt=%d", an.ulData, an.ulRT)
	}
	if got := an.DownlinkLossPct(); got != 50 {
		t.Fatalf("downlink loss = %.2f, want 50", got)
	}

	an.StartUplink()
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1100, 100))
	an.Observe(makeTCPDataPacket(client, server, 40001, uint16(tcpPort), 1200, 100))
	an.Observe(makeTCPDataPacket(server, client, uint16(tcpPort), 40001, 5100, 100))
	an.Observe(makeTCPDataPacket(server, client, uint16(tcpPort), 40001, 5100, 100))
	an.EndPhase()

	if an.ulData != 2 || an.ulRT != 0 {
		t.Fatalf("uplink counters: data=%d rt=%d, want data=2 rt=0", an.ulData, an.ulRT)
	}
	if got := an.UplinkLossPct(); got != 0 {
		t.Fatalf("uplink loss = %.2f, want 0", got)
	}

	if an.dlData != 2 || an.dlRT != 1 {
		t.Fatalf("uplink phase must not touch downlink counters: data=%d rt=%d", an.dlData, an.dlRT)
	}
}

// UDP load flows cannot be measured from a one-sided capture: any pattern of
// UDP traffic on the load port, including a real retransmit-shaped one,
// must report 0 loss.
func TestBufferbloatAnalyzer_UDPLoadReportsZero(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	udpPort := 5202

	an := NewBufferbloatLossAnalyzer(client, server, 5201, udpPort, 6121, "udp", "tcp")
	an.StartUplink()
	for i := 0; i < 10; i++ {
		an.Observe(makePacket(client, server, "udp", 40003, uint16(udpPort)))
	}
	an.EndPhase()
	if got := an.UplinkLossPct(); got != 0 {
		t.Fatalf("UDP uplink load must report 0 loss, got %.2f", got)
	}

	an.StartDownlink()
	for i := 0; i < 10; i++ {
		an.Observe(makePacket(server, client, "udp", uint16(udpPort), 40003))
	}
	an.EndPhase()
	if got := an.DownlinkLossPct(); got != 0 {
		t.Fatalf("UDP downlink load must report 0 loss, got %.2f", got)
	}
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

// The automatic client capture keeps headers only. The analyzer must count
// each segment's wire payload (TCPPayloadLen), not the few bytes captured:
// otherwise a retransmission's share of the bytes is wrong, and a segment
// whose captured payload is empty is not counted at all.
func TestBufferbloatAnalyzer_TruncatedCaptureCountsWireBytes(t *testing.T) {
	client := net.ParseIP("192.0.2.10")
	server := net.ParseIP("192.0.2.20")
	an := NewBufferbloatLossAnalyzer(client, server, 5201, 0, 0, "tcp", "tcp")
	an.StartUplink()

	for _, seq := range []uint32{1000, 2448, 3896, 2448} {
		an.Observe(capturedPacket(ethTCPFrame(t, false, seq, 1448), HeaderSnapLen))
	}
	if an.ulData != 4 || an.ulBytes != 4*1448 {
		t.Fatalf("uplink data = %d segments, %d bytes; want 4 and %d", an.ulData, an.ulBytes, 4*1448)
	}
	if an.ulRT != 1 || an.ulRTB != 1448 {
		t.Fatalf("retransmitted = %d segments, %d bytes; want 1 and 1448", an.ulRT, an.ulRTB)
	}
	if got := an.UplinkLossPct(); math.Abs(got-25) > 1e-9 {
		t.Fatalf("UplinkLossPct = %.3f, want 25", got)
	}
}
