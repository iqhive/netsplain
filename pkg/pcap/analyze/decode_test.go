package analyze_test

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

var (
	client4 = netip.MustParseAddrPort("192.0.2.5:51234")
	server4 = netip.MustParseAddrPort("203.0.113.50:5201")
	client6 = netip.MustParseAddrPort("[2001:db8::5]:51234")
	server6 = netip.MustParseAddrPort("[2001:db8::50]:5201")
)

// ethHeader is an untagged Ethernet header.
func ethHeader(etherType uint16) []byte {
	b := []byte{0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01}
	return binary.BigEndian.AppendUint16(b, etherType)
}

// tcpHeader serialises a 20-byte TCP header without options.
func tcpHeader(t *testing.T, src, dst uint16, seq uint32) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	tcp := &layers.TCP{SrcPort: layers.TCPPort(src), DstPort: layers.TCPPort(dst), Seq: seq, ACK: true, PSH: true, Window: 512}
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, tcp); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

// ipv4Header is a 20-byte IPv4 header; flagsFrag holds the flags and
// fragment offset field as on the wire.
func ipv4Header(proto uint8, totalLen, flagsFrag uint16, src, dst netip.Addr) []byte {
	b := make([]byte, 20)
	b[0], b[8], b[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(b[2:4], totalLen)
	binary.BigEndian.PutUint16(b[6:8], flagsFrag)
	copy(b[12:16], src.AsSlice())
	copy(b[16:20], dst.AsSlice())
	return b
}

// ipv6Header is a 40-byte IPv6 header.
func ipv6Header(next uint8, payloadLen uint16, src, dst netip.Addr) []byte {
	b := make([]byte, 40)
	b[0], b[6], b[7] = 0x60, next, 64
	binary.BigEndian.PutUint16(b[4:6], payloadLen)
	s16, d16 := src.As16(), dst.As16()
	copy(b[8:24], s16[:])
	copy(b[24:40], d16[:])
	return b
}

// dataSegment is a 1448-byte TCP data segment from the client.
func dataSegment(c *analyzetest.Capture, client, server netip.AddrPort) analyzetest.Segment {
	return analyzetest.Segment{Src: client, Dst: server, DF: true, PayloadLen: 1448,
		TCP: &layers.TCP{ACK: true, PSH: true, Seq: 1001, Ack: 5001, Window: 2048}}
}

// wholePackets keeps packets as tcpdump does by default.
var wholePackets = []analyzetest.Option{analyzetest.WithSnapLen(262144)}

// Every link type the captures use, VLAN tags, IPv6 extension headers,
// fragments and the length quirks of host-side captures decode to the
// packet the analyzers expect, with the payload length the wire carried.
func TestDecode(t *testing.T) {
	type want struct {
		decoded    int64
		version    uint8
		vlans      int
		payloadLen int
		fragment   bool
		src        string
		note       string
	}
	for _, tc := range []struct {
		name  string
		opts  []analyzetest.Option
		write func(t *testing.T, c *analyzetest.Capture)
		want  want
	}{
		{"ethernet ipv4", nil, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client4, server4))
		}, want{decoded: 1, version: 4, payloadLen: 1448, src: "192.0.2.5"}},
		{"one vlan tag", []analyzetest.Option{analyzetest.WithVLAN(100)}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client4, server4))
		}, want{decoded: 1, version: 4, vlans: 1, payloadLen: 1448, src: "192.0.2.5"}},
		{"two vlan tags", []analyzetest.Option{analyzetest.WithVLAN(100, 200)}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client6, server6))
		}, want{decoded: 1, version: 6, vlans: 2, payloadLen: 1448, src: "2001:db8::5"}},
		{"qinq", []analyzetest.Option{analyzetest.WithQinQ(10, 20)}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client4, server4))
		}, want{decoded: 1, version: 4, vlans: 2, payloadLen: 1448, src: "192.0.2.5"}},
		{"linux sll", []analyzetest.Option{analyzetest.WithLinkType(layers.LinkTypeLinuxSLL)}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client4, server4))
		}, want{decoded: 1, version: 4, payloadLen: 1448, src: "192.0.2.5"}},
		{"linux sll2", []analyzetest.Option{analyzetest.WithSLL2()}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client6, server6))
		}, want{decoded: 1, version: 6, payloadLen: 1448, src: "2001:db8::5"}},
		{"null", []analyzetest.Option{analyzetest.WithLinkType(layers.LinkTypeNull)}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client6, server6))
		}, want{decoded: 1, version: 6, payloadLen: 1448, src: "2001:db8::5"}},
		{"raw", []analyzetest.Option{analyzetest.WithLinkType(layers.LinkTypeRaw)}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client4, server4))
		}, want{decoded: 1, version: 4, payloadLen: 1448, src: "192.0.2.5"}},
		{"ipv6 hop-by-hop", nil, func(t *testing.T, c *analyzetest.Capture) {
			hbh := []byte{6, 0, 1, 4, 0, 0, 0, 0}
			tcp := tcpHeader(t, 51234, 5201, 1001)
			ip := ipv6Header(0, uint16(len(hbh)+len(tcp)+1000), client6.Addr(), server6.Addr())
			frame := append(append(append(ethHeader(0x86dd), ip...), hbh...), tcp...)
			c.WriteRaw(frame, len(frame)+1000)
		}, want{decoded: 1, version: 6, payloadLen: 1000, src: "2001:db8::5"}},
		{"ipv4-mapped ipv6 addresses", []analyzetest.Option{analyzetest.WithLinkType(layers.LinkTypeRaw)}, func(t *testing.T, c *analyzetest.Capture) {
			tcp := tcpHeader(t, 51234, 5201, 1001)
			ip := ipv6Header(6, uint16(len(tcp)+100), netip.MustParseAddr("::ffff:192.0.2.5"), netip.MustParseAddr("::ffff:203.0.113.50"))
			c.WriteRaw(append(ip, tcp...), 40+len(tcp)+100)
		}, want{decoded: 1, version: 6, payloadLen: 100, src: "192.0.2.5"}},
		{"ipv4 fragments", nil, func(t *testing.T, c *analyzetest.Capture) {
			udp := make([]byte, 8)
			binary.BigEndian.PutUint16(udp[0:2], 40000)
			binary.BigEndian.PutUint16(udp[2:4], 5201)
			binary.BigEndian.PutUint16(udp[4:6], 3008)
			first := append(append(ethHeader(0x0800), ipv4Header(17, 1500, 0x2000, client4.Addr(), server4.Addr())...), udp...)
			c.WriteRaw(first, 14+1500)
			second := append(ethHeader(0x0800), ipv4Header(17, 1528, 185, client4.Addr(), server4.Addr())...)
			c.WriteRaw(second, 14+1528)
		}, want{decoded: 1, version: 4, payloadLen: 3000, fragment: true, src: "192.0.2.5", note: "1 non-first IP fragments"}},
		{"ipv4 total length 0 (TSO)", nil, func(t *testing.T, c *analyzetest.Capture) {
			data, wire := c.Frame(dataSegment(c, client4, server4))
			binary.BigEndian.PutUint16(data[14+2:14+4], 0)
			c.WriteRaw(data, wire)
		}, want{decoded: 1, version: 4, payloadLen: 1448, src: "192.0.2.5"}},
		{"ipv4 BIG TCP", wholePackets, func(t *testing.T, c *analyzetest.Capture) {
			s := dataSegment(c, client4, server4)
			s.PayloadLen = 100_000
			c.Write(s)
		}, want{decoded: 1, version: 4, payloadLen: 100_000, src: "192.0.2.5"}},
		{"ipv4 BIG TCP of exactly 64 KB", wholePackets, func(t *testing.T, c *analyzetest.Capture) {
			s := dataSegment(c, client4, server4)
			s.PayloadLen = 1<<16 - 40
			c.Write(s)
		}, want{decoded: 1, version: 4, payloadLen: 1<<16 - 40, src: "192.0.2.5"}},
		{"ipv4 BIG TCP, headers only", nil, func(t *testing.T, c *analyzetest.Capture) {
			s := dataSegment(c, client4, server4)
			s.PayloadLen = 100_000
			c.Write(s)
		}, want{decoded: 1, version: 4, payloadLen: 100_000, src: "192.0.2.5"}},
		{"ipv4 BIG TCP with IP options", wholePackets, func(t *testing.T, c *analyzetest.Capture) {
			ip := append(ipv4Header(6, 0, 0x4000, client4.Addr(), server4.Addr()), 0x94, 4, 0, 0) // router alert
			ip[0] = 0x46
			frame := append(append(append(ethHeader(0x0800), ip...), tcpHeader(t, 51234, 5201, 1001)...), make([]byte, 70_000)...)
			c.WriteRaw(frame, len(frame))
		}, want{decoded: 1, version: 4, payloadLen: 70_000, src: "192.0.2.5"}},
		{"padded 60-byte ack", nil, func(t *testing.T, c *analyzetest.Capture) {
			ack := analyzetest.Segment{Src: client4, Dst: server4, TCP: &layers.TCP{ACK: true, Seq: 1001, Ack: 5001, Window: 2048}}
			data, _ := c.Frame(ack)
			if len(data) != 54 {
				t.Fatalf("ACK frame is %d bytes", len(data))
			}
			c.WriteRaw(append(data, make([]byte, 6)...), 60)
		}, want{decoded: 1, version: 4, payloadLen: 0, src: "192.0.2.5"}},
		{"wire length with fcs", nil, func(t *testing.T, c *analyzetest.Capture) {
			data, wire := c.Frame(dataSegment(c, client4, server4))
			c.WriteRaw(data, wire+4)
		}, want{decoded: 1, version: 4, payloadLen: 1448, src: "192.0.2.5"}},
		{"truncated transport header", []analyzetest.Option{analyzetest.WithSnapLen(44)}, func(t *testing.T, c *analyzetest.Capture) {
			c.Write(dataSegment(c, client4, server4))
		}, want{decoded: 0, note: "1 cut short inside the IP or transport header"}},
		{"not ip", nil, func(t *testing.T, c *analyzetest.Capture) {
			c.WriteRaw(append(ethHeader(0x0806), make([]byte, 28)...), 60)
		}, want{decoded: 0, note: "1 not IPv4 or IPv6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t, tc.opts...)
			tc.write(t, c)
			f, rec := analyzetest.Recorder()
			rep := analyzetest.Run(t, c, analyze.Options{}, f)
			if rep.Decoded != tc.want.decoded || int64(len(rec.Packets)) != tc.want.decoded {
				t.Fatalf("decoded %d (%d observed), want %d; notes %q", rep.Decoded, len(rec.Packets), tc.want.decoded, rep.Notes)
			}
			if tc.want.note != "" && !strings.Contains(strings.Join(rep.Notes, "\n"), tc.want.note) {
				t.Errorf("notes %q do not say %q", rep.Notes, tc.want.note)
			}
			if tc.want.decoded == 0 {
				return
			}
			p := rec.Packets[0]
			if p.IPVersion != tc.want.version || p.VLANs != tc.want.vlans || p.PayloadLen != tc.want.payloadLen ||
				p.Fragment != tc.want.fragment || p.Src.Addr().String() != tc.want.src {
				t.Fatalf("decoded %+v\nwant %+v", p, tc.want)
			}
		})
	}
}

// GoPacket hands the record to gopacket with the capture info set, so
// analyzers written for live observers can read files.
func TestPacketGoPacket(t *testing.T) {
	c := analyzetest.New(t)
	c.Write(dataSegment(c, client4, server4))
	var payload int
	var truncated bool
	f := analyze.Factory{Name: "gopacket", New: func() analyze.Analyzer {
		return analyzerFunc(func(p *analyze.Packet) {
			gp := p.GoPacket()
			if tcp, ok := gp.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
				payload = len(tcp.Payload) + gp.Metadata().Length - gp.Metadata().CaptureLength
				truncated = gp.Metadata().Truncated
			}
		})
	}}
	analyzetest.Run(t, c, analyze.Options{}, f)
	if payload != 1448 || !truncated {
		t.Fatalf("gopacket view: payload %d, truncated %v", payload, truncated)
	}
}

// analyzerFunc is an Analyzer that only observes.
type analyzerFunc func(p *analyze.Packet)

func (f analyzerFunc) Name() string                           { return "func" }
func (f analyzerFunc) Observe(p *analyze.Packet)              { f(p) }
func (f analyzerFunc) Finish(env *analyze.Env) analyze.Result { return analyze.Result{} }
