// Package analyzetest builds synthetic packet captures for analyzer tests.
package analyzetest

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// DefaultStart is the capture clock's default origin.
var DefaultStart = time.Date(2025, 1, 1, 7, 0, 0, 0, time.UTC)

// Option configures a Capture.
type Option func(*Capture)

// WithSnapLen sets the snapshot length (default pcap.HeaderSnapLen, 128).
func WithSnapLen(n int) Option { return func(c *Capture) { c.snap = n } }

// WithLinkType sets the link type: Ethernet (default), LinuxSLL, Raw or
// Null.
func WithLinkType(lt layers.LinkType) Option { return func(c *Capture) { c.link = uint32(lt) } }

// WithSLL2 writes Linux cooked v2 (link type 276) records, which
// layers.LinkType cannot express.
func WithSLL2() Option { return func(c *Capture) { c.link = analyze.LinkTypeLinuxSLL2 } }

// WithVLAN puts 802.1Q tags (TPID 0x8100) with these ids, outermost
// first, in front of every Ethernet packet.
func WithVLAN(ids ...uint16) Option {
	return func(c *Capture) {
		for _, id := range ids {
			c.tags = append(c.tags, vlanTag{0x8100, id})
		}
	}
}

// WithQinQ puts an 802.1ad service tag (TPID 0x88a8) and an 802.1Q
// customer tag in front of every Ethernet packet.
func WithQinQ(outer, inner uint16) Option {
	return func(c *Capture) { c.tags = append(c.tags, vlanTag{0x88a8, outer}, vlanTag{0x8100, inner}) }
}

// WithStart sets the clock's origin (default DefaultStart).
func WithStart(t time.Time) Option { return func(c *Capture) { c.now = t } }

// WithPcapNG writes a pcapng file (one interface) instead of a pcap.
func WithPcapNG() Option { return func(c *Capture) { c.ng = true } }

type vlanTag struct {
	tpid uint16
	id   uint16
}

// Capture is a capture being built, with its own clock.
type Capture struct {
	t    testing.TB
	snap int
	link uint32
	tags []vlanTag
	ng   bool
	now  time.Time

	buf     bytes.Buffer
	w       *pcapgo.Writer
	ngw     *pcapgo.NgWriter
	path    string
	packets int
}

// New starts an empty capture.
func New(t testing.TB, opts ...Option) *Capture {
	t.Helper()
	c := &Capture{t: t, snap: pcap.HeaderSnapLen, link: uint32(layers.LinkTypeEthernet), now: DefaultStart}
	for _, o := range opts {
		o(c)
	}
	if c.ng {
		w, err := pcapgo.NewNgWriterInterface(&c.buf, pcapgo.NgInterface{
			Name: "test0", LinkType: layers.LinkType(c.link), SnapLength: uint32(c.snap), TimestampResolution: 9,
		}, pcapgo.DefaultNgWriterOptions)
		if err != nil {
			t.Fatalf("analyzetest: pcapng writer: %v", err)
		}
		c.ngw = w
		return c
	}
	// The file header is written here, not by pcapgo, whose link type is
	// 8 bits wide (SLL2 is 276).
	var hdr [24]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b23c4d)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(c.snap))
	binary.LittleEndian.PutUint32(hdr[20:24], c.link)
	c.buf.Write(hdr[:])
	c.w = pcapgo.NewWriterNanos(&c.buf)
	return c
}

// Now is the capture clock.
func (c *Capture) Now() time.Time { return c.now }

// Advance moves the clock forward.
func (c *Capture) Advance(d time.Duration) { c.now = c.now.Add(d) }

// Set sets the clock.
func (c *Capture) Set(t time.Time) { c.now = t }

// Packets is how many records were written.
func (c *Capture) Packets() int { return c.packets }

// Segment is one TCP segment or UDP datagram to write.
type Segment struct {
	// Time stamps the record; zero means the capture's clock.
	Time     time.Time
	Src, Dst netip.AddrPort
	// TTL defaults to 64; DF and IPID are IPv4's.
	TTL, TOS uint8
	IPID     uint16
	DF       bool
	// TCP holds flags, seq, ack, window and options (not the payload);
	// nil for UDP. Ports come from Src and Dst.
	TCP *layers.TCP
	// PayloadLen is the payload's wire length; only the part the
	// snapshot length keeps is materialised. A TCP segment of more than
	// 64 KB over IPv4 is a BIG TCP super-segment, with a total length of 0.
	PayloadLen int
	// Payload is the payload's leading bytes (a UDP stamp, a trial
	// request); the rest is zero-filled.
	Payload []byte

	// Set by SegOptions and resolved by TCPConn.
	sackRel   [][2]uint32
	tfoCookie int
	noOptions bool
}

// Sink takes segments: a Capture, a Tee, or a test's own transforming tap.
type Sink interface{ Write(s Segment) }

// SinkFunc adapts a function to a Sink.
type SinkFunc func(Segment)

// Write calls f.
func (f SinkFunc) Write(s Segment) { f(s) }

// Tee writes every segment to each sink (a copy each, so one may change
// its segment without affecting the others).
func Tee(sinks ...Sink) Sink {
	return SinkFunc(func(s Segment) {
		for _, k := range sinks {
			c := s
			if s.TCP != nil {
				tcp := *s.TCP
				tcp.Options = append([]layers.TCPOption(nil), s.TCP.Options...)
				c.TCP = &tcp
			}
			k.Write(c)
		}
	})
}

// Write records s.
func (c *Capture) Write(s Segment) {
	c.t.Helper()
	data, wire := c.Frame(s)
	ts := s.Time
	if ts.IsZero() {
		ts = c.now
	}
	c.record(data, wire, ts)
}

// WriteRaw records hand-built link-layer bytes (cut to the snapshot
// length) with wireLen as the packet's original length, at the clock's
// time.
func (c *Capture) WriteRaw(data []byte, wireLen int) {
	c.t.Helper()
	data = append([]byte(nil), data...)
	if len(data) > c.snap {
		data = data[:c.snap]
	}
	c.record(data, max(wireLen, len(data)), c.now)
}

func (c *Capture) record(data []byte, wire int, ts time.Time) {
	c.t.Helper()
	if c.path != "" {
		c.t.Fatalf("analyzetest: Write after Path: the file is already written")
	}
	ci := gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(data), Length: wire}
	var err error
	switch {
	case c.ngw != nil:
		err = c.ngw.WritePacket(ci, data)

	default:
		err = c.w.WritePacket(ci, data)
	}
	if err != nil {
		c.t.Fatalf("analyzetest: write record: %v", err)
	}
	c.packets++
}

// Frame is the record Write would add for s: the captured bytes and the
// packet's wire length. Tests that build a capture by hand (a pcapng file
// with several interfaces) use it.
func (c *Capture) Frame(s Segment) (data []byte, wireLen int) {
	c.t.Helper()
	src, dst := s.Src.Addr().Unmap(), s.Dst.Addr().Unmap()
	v4 := src.Is4()
	if v4 != dst.Is4() {
		c.t.Fatalf("analyzetest: %s and %s are of different families", s.Src, s.Dst)
	}
	ttl := s.TTL
	if ttl == 0 {
		ttl = 64
	}
	payloadLen := max(s.PayloadLen, len(s.Payload))

	ipHdr := 40
	proto := layers.IPProtocolUDP
	l4Hdr := 8
	if s.TCP != nil {
		proto = layers.IPProtocolTCP
		l4Hdr = tcpHeaderLen(s.TCP.Options)
	}
	if v4 {
		ipHdr = 20
	}
	link := c.linkHeader(v4)
	room := max(0, c.snap-len(link)-ipHdr-l4Hdr)
	payload := make([]byte, min(payloadLen, room))
	copy(payload, s.Payload)

	var ip gopacket.NetworkLayer
	var ipLayer gopacket.SerializableLayer
	switch {
	case v4:
		ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: ttl, TOS: s.TOS, Id: s.IPID, Protocol: proto,
			SrcIP: src.AsSlice(), DstIP: dst.AsSlice()}
		if s.DF {
			ip4.Flags = layers.IPv4DontFragment
		}
		ip, ipLayer = ip4, ip4

	default:
		ip6 := &layers.IPv6{Version: 6, TrafficClass: s.TOS, HopLimit: ttl, NextHeader: proto,
			SrcIP: src.AsSlice(), DstIP: dst.AsSlice()}
		ip, ipLayer = ip6, ip6
	}
	var l4 gopacket.SerializableLayer
	switch {
	case s.TCP != nil:
		tcp := *s.TCP
		tcp.SrcPort, tcp.DstPort = layers.TCPPort(s.Src.Port()), layers.TCPPort(s.Dst.Port())
		_ = tcp.SetNetworkLayerForChecksum(ip)
		l4 = &tcp

	default:
		udp := &layers.UDP{SrcPort: layers.UDPPort(s.Src.Port()), DstPort: layers.UDPPort(s.Dst.Port())}
		_ = udp.SetNetworkLayerForChecksum(ip)
		l4 = udp
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ipLayer, l4, gopacket.Payload(payload)); err != nil {
		c.t.Fatalf("analyzetest: serialise: %v", err)
	}
	pkt := buf.Bytes()
	if got := len(pkt) - ipHdr; got-len(payload) != l4Hdr {
		c.t.Fatalf("analyzetest: transport header is %d bytes, expected %d", got-len(payload), l4Hdr)
	}

	total := ipHdr + l4Hdr + payloadLen
	switch {
	case v4:
		length := uint16(total)
		if total > 0xffff {
			if s.TCP == nil {
				c.t.Fatalf("analyzetest: IPv4 packet of %d bytes", total)
			}
			// As Linux writes an IPv4 BIG TCP super-segment.
			length = 0
		}
		binary.BigEndian.PutUint16(pkt[2:4], length)

	default:
		if total-40 > 0xffff {
			c.t.Fatalf("analyzetest: IPv6 payload of %d bytes", total-40)
		}
		binary.BigEndian.PutUint16(pkt[4:6], uint16(total-40))
	}
	if s.TCP == nil && l4Hdr+payloadLen <= 0xffff {
		binary.BigEndian.PutUint16(pkt[ipHdr+4:ipHdr+6], uint16(l4Hdr+payloadLen))
	}
	data = append(link, pkt...)
	wireLen = len(link) + total
	if len(data) > c.snap {
		data = data[:c.snap]
	}
	return data, wireLen
}

// tcpHeaderLen is the length gopacket serialises a TCP header with these
// options to: 20 bytes plus the options, padded to a multiple of 4.
func tcpHeaderLen(opts []layers.TCPOption) int {
	n := 0
	for _, o := range opts {
		switch o.OptionType {
		case layers.TCPOptionKindEndList, layers.TCPOptionKindNop:
			n++
		default:
			n += 2 + len(o.OptionData)
		}
	}
	return 20 + (n+3)/4*4
}

// linkHeader is the link-layer header of an IPv4 or IPv6 packet.
func (c *Capture) linkHeader(v4 bool) []byte {
	etherType := uint16(0x86dd)
	if v4 {
		etherType = 0x0800
	}
	be16 := func(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
	switch c.link {
	case uint32(layers.LinkTypeEthernet):
		b := []byte{0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01}
		for _, tag := range c.tags {
			b = be16(b, tag.tpid)
			b = be16(b, tag.id&0x0fff)
		}
		return be16(b, etherType)
	case uint32(layers.LinkTypeLinuxSLL):

		b := []byte{0, 4, 0, 1, 0, 6, 0x02, 0, 0, 0, 0, 0x01, 0, 0}
		return be16(b, etherType)
	case analyze.LinkTypeLinuxSLL2:

		b := be16(nil, etherType)
		b = append(b, 0, 0, 0, 0, 0, 2, 0, 1, 4, 6, 0x02, 0, 0, 0, 0, 0x01, 0, 0)
		return b
	case uint32(layers.LinkTypeNull), uint32(layers.LinkTypeLoop):
		family := uint32(30)
		if v4 {
			family = 2
		}
		return binary.LittleEndian.AppendUint32(nil, family)
	case uint32(layers.LinkTypeRaw), uint32(layers.LinkTypeIPv4), uint32(layers.LinkTypeIPv6):
		return nil
	}
	c.t.Fatalf("analyzetest: link type %d is not supported", c.link)
	return nil
}

// Bytes is the capture file's content so far.
func (c *Capture) Bytes() []byte {
	if c.ngw != nil {
		if err := c.ngw.Flush(); err != nil {
			c.t.Fatalf("analyzetest: flush: %v", err)
		}
	}
	return c.buf.Bytes()
}

// Path writes the capture to a file in the test's temporary directory,
// once, and returns its path; nothing may be written after it.
func (c *Capture) Path() string {
	c.t.Helper()
	if c.path != "" {
		return c.path
	}
	name := "capture.pcap"
	if c.ng {
		name = "capture.pcapng"
	}
	dir := c.t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, c.Bytes(), 0o600); err != nil {
		c.t.Fatalf("analyzetest: %v", err)
	}
	c.path = path
	return path
}
