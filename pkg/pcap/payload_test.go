package pcap

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// ethTCPFrame serialises an Ethernet frame carrying a TCP segment with
// payloadLen payload bytes, over IPv6 when v6 is set. TCP carries the
// timestamp option, as test traffic does.
func ethTCPFrame(t *testing.T, v6 bool, seq uint32, payloadLen int) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	tcp := &layers.TCP{
		SrcPort: 40001, DstPort: 5201, Seq: seq, ACK: true, PSH: true, Window: 512,
		Options: []layers.TCPOption{
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindNop},
			{OptionType: layers.TCPOptionKindTimestamps, OptionLength: 10, OptionData: make([]byte, 8)},
		},
	}
	var ip gopacket.SerializableLayer
	switch {
	case v6:
		eth.EthernetType = layers.EthernetTypeIPv6
		ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP,
			SrcIP: net.ParseIP("2001:db8::10"), DstIP: net.ParseIP("2001:db8::20")}
		_ = tcp.SetNetworkLayerForChecksum(ip6)
		ip = ip6

	default:
		ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP,
			SrcIP: net.ParseIP("192.0.2.10").To4(), DstIP: net.ParseIP("192.0.2.20").To4()}
		_ = tcp.SetNetworkLayerForChecksum(ip4)
		ip = ip4
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(make([]byte, payloadLen))); err != nil {
		t.Fatalf("serialise: %v", err)
	}
	return buf.Bytes()
}

// capturedPacket decodes data as a capture with snapshot length snap hands
// it to the analyzers: cut to snap bytes, the original length kept in the
// metadata.
func capturedPacket(data []byte, snap int) gopacket.Packet {
	captured := data
	if len(captured) > snap {
		captured = captured[:snap]
	}
	pkt := gopacket.NewPacket(captured, layers.LinkTypeEthernet, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	md := pkt.Metadata()
	md.CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(captured), Length: len(data)}
	md.Truncated = md.Truncated || len(captured) < len(data)
	return pkt
}

func tcpOf(t *testing.T, pkt gopacket.Packet) *layers.TCP {
	t.Helper()
	tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok {
		t.Fatalf("no TCP layer in a %d-byte capture: %v", len(pkt.Data()), pkt.ErrorLayer())
	}
	return tcp
}

// A headers-only capture keeps the IP and TCP headers whole and the
// payload's wire length: TCPPayloadLen reports it, not the bytes captured.
func TestTCPPayloadLenTruncatedCapture(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		frame := ethTCPFrame(t, v6, 1000, 1448)
		pkt := capturedPacket(frame, HeaderSnapLen)
		tcp := tcpOf(t, pkt)
		if len(tcp.Payload) >= 1448 {
			t.Fatalf("v6=%v: the capture was not cut short (%d payload bytes captured)", v6, len(tcp.Payload))
		}
		if got := TCPPayloadLen(pkt, tcp); got != 1448 {
			t.Errorf("v6=%v: TCPPayloadLen = %d, want the wire length 1448", v6, got)
		}

		whole := capturedPacket(frame, FullSnapLen)
		if got := TCPPayloadLen(whole, tcpOf(t, whole)); got != 1448 {
			t.Errorf("v6=%v: whole packet: TCPPayloadLen = %d, want 1448", v6, got)
		}
	}

	ack := ethTCPFrame(t, false, 1000, 0)
	padded := append(append([]byte(nil), ack...), make([]byte, 6)...)
	pkt := capturedPacket(padded, HeaderSnapLen)
	if got := TCPPayloadLen(pkt, tcpOf(t, pkt)); got != 0 {
		t.Errorf("padded ACK: TCPPayloadLen = %d, want 0", got)
	}
	if got := TCPPayloadLen(nil, nil); got != 0 {
		t.Errorf("TCPPayloadLen(nil, nil) = %d", got)
	}
}

// WirePayloadLen adds the bytes a snapshot length cut off, and only when
// the capture info describes the data it is given.
func TestWirePayloadLen(t *testing.T) {
	for _, tc := range []struct {
		name                string
		payload, data       int
		captureLen, wireLen int
		want                int
	}{
		{"truncated", 62, 128, 128, 1514, 1448},
		{"whole packet", 1448, 1514, 1514, 1514, 1448},
		{"no payload captured", 0, 128, 128, 65549, 65421},
		{"info of other data", 62, 100, 128, 1514, 62},
		{"original shorter than captured", 10, 60, 60, 54, 10},
	} {
		ci := gopacket.CaptureInfo{CaptureLength: tc.captureLen, Length: tc.wireLen}
		if got := WirePayloadLen(tc.payload, tc.data, ci); got != tc.want {
			t.Errorf("%s: WirePayloadLen(%d, %d, %d/%d) = %d, want %d", tc.name, tc.payload, tc.data, tc.captureLen, tc.wireLen, got, tc.want)
		}
	}
}

// HeaderSnapLen holds the largest headers the capture expects: Ethernet
// with two VLAN tags, IPv6 and TCP with 40 bytes of options.
func TestHeaderSnapLenHoldsHeaders(t *testing.T) {
	const largest = 14 + 2*4 + 40 + 60
	if HeaderSnapLen < largest {
		t.Fatalf("HeaderSnapLen %d < %d bytes of headers", HeaderSnapLen, largest)
	}
}

// A truncated record keeps the packet's original length in the file, so
// anything reading the capture later (an analyzer, Wireshark) still sees
// how big each packet was; the file header carries the snapshot length the
// capture used.
func TestTruncatedCaptureKeepsOriginalLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "headers.pcap")
	pc, err := NewPacketCapture(CaptureConfig{OutputFile: path, RingBufferSize: 10, MaxFileSize: 1 << 20, SnapLen: HeaderSnapLen})
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.Start(); err != nil {
		t.Fatal(err)
	}
	frame := ethTCPFrame(t, true, 5000, 1428)
	if err := pc.capturePacketOwned(append([]byte(nil), frame[:HeaderSnapLen]...), time.Now(), len(frame)); err != nil {
		t.Fatal(err)
	}
	if err := pc.Stop(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if r.Snaplen() != HeaderSnapLen {
		t.Errorf("file header snaplen = %d, want %d", r.Snaplen(), HeaderSnapLen)
	}
	data, ci, err := r.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	if ci.CaptureLength != HeaderSnapLen || len(data) != HeaderSnapLen || ci.Length != len(frame) {
		t.Fatalf("record: captured %d (%d bytes), original %d; want %d and %d", ci.CaptureLength, len(data), ci.Length, HeaderSnapLen, len(frame))
	}
	pkt := gopacket.NewPacket(data, r.LinkType(), gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	pkt.Metadata().CaptureInfo = ci
	if got := TCPPayloadLen(pkt, tcpOf(t, pkt)); got != 1428 {
		t.Errorf("payload read back from the file = %d, want 1428", got)
	}
	if _, _, err := r.ReadPacketData(); !errors.Is(err, io.EOF) {
		t.Errorf("want one record, then EOF: %v", err)
	}
}

func TestCaptureConfigSnapLen(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{0, FullSnapLen}, {-1, FullSnapLen}, {128, 128}, {FullSnapLen + 1, FullSnapLen}} {
		if got := (CaptureConfig{SnapLen: tc.in}).snapLen(); got != tc.want {
			t.Errorf("snapLen(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
