//go:build linux && cgo

package client

import (
	"crypto/tls"
	"net"
	"net/http/httptest"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func serializeTCPPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort int, seq uint32, payloadLen int) gopacket.Packet {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	ip4 := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    net.ParseIP(srcIP),
		DstIP:    net.ParseIP(dstIP),
		Protocol: layers.IPProtocolTCP,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	if err := gopacket.SerializeLayers(buf, opts, ip4, tcp, gopacket.Payload(make([]byte, payloadLen))); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
}

// The packet-capture retransmission fallback must count only the measured
// connection, in either direction.
func TestPacketCaptureDetectorFiltersByFlow(t *testing.T) {
	d := &packetCaptureDetector{
		seqTracker: make(map[string]uint32),
	}

	local := "192.0.2.10:40001"
	remote := "192.0.2.20:5201"

	d.analyzePacket(serializeTCPPacket(t, "192.0.2.10", "192.0.2.20", 40001, 5201, 1000, 100), local, remote)
	d.analyzePacket(serializeTCPPacket(t, "192.0.2.10", "192.0.2.20", 40001, 5201, 1000, 100), local, remote)

	d.analyzePacket(serializeTCPPacket(t, "192.0.2.30", "192.0.2.40", 55555, 443, 1000, 100), local, remote)
	d.analyzePacket(serializeTCPPacket(t, "192.0.2.30", "192.0.2.40", 55555, 443, 1000, 100), local, remote)

	if d.retransmitCount != 1 {
		t.Errorf("expected exactly 1 retransmission for the measured flow, got %d", d.retransmitCount)
	}
	if len(d.seqTracker) != 1 {
		t.Errorf("expected only the measured flow to be tracked, got %d flows", len(d.seqTracker))
	}
}

// getTCPRetransmitStats must unwrap *tls.Conn so TLS sessions can use
// native tcp_info statistics.
func TestGetTCPRetransmitStatsUnwrapsTLSConn(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()

	raw, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()

	tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})

	stats := getTCPRetransmitStats(tlsConn)
	if stats == nil {
		t.Fatal("expected native tcp_info stats for a TLS connection, got nil")
	}
}
