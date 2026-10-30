package analyze

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/iqhive/netsplain/pkg/common"
)

// Packet is one decoded IPv4/IPv6 TCP or UDP packet as the analyzers see
// it. The core reuses a single Packet, its layers and its byte slices for
// every record, so everything here is valid only during Observe: an
// analyzer copies what it keeps (values, not slices or layer pointers).
type Packet struct {
	// Index is the record's position among the records inside the
	// analysis window, from 0.
	Index     int64
	Timestamp time.Time
	// CaptureLen is how many bytes the record holds; WireLen the packet's
	// length on the wire (more when the snapshot length cut it short).
	CaptureLen, WireLen int

	// Data is the record's raw bytes, LinkType how to read them.
	Data     []byte
	LinkType layers.LinkType

	// VLANs counts 802.1Q/802.1ad tags in front of the IP header.
	VLANs     int
	IPVersion uint8
	// Src and Dst are unmapped: an IPv4-mapped IPv6 address reads as IPv4.
	Src, Dst netip.Addr
	// TTL is the IPv4 TTL or IPv6 hop limit, TOS the IPv4 TOS byte or the
	// IPv6 traffic class; IPID and DF are IPv4's (zero for IPv6).
	TTL, TOS uint8
	IPID     uint16
	DF       bool
	// Fragment is set on any IP fragment. Only first fragments reach the
	// analyzers; later ones carry no transport header.
	Fragment bool

	// Exactly one of IPv4/IPv6 and one of TCP/UDP is set.
	IPv4 *layers.IPv4
	IPv6 *layers.IPv6
	TCP  *layers.TCP
	UDP  *layers.UDP

	SrcPort, DstPort uint16
	// PayloadLen is the transport payload's length on the wire, from the
	// record's original length when the capture kept headers only, and
	// never counting Ethernet padding or a trailing FCS. For the first
	// fragment of a UDP datagram it is the whole datagram's payload.
	PayloadLen int
	// Payload is the captured prefix of the payload (len <= PayloadLen):
	// with a headers-only capture, the first few bytes at most.
	Payload []byte

	// Flow is the packet's flow, FromClient its direction in it.
	Flow       *Flow
	FromClient bool

	ci       gopacket.CaptureInfo
	opts     common.TCPOptions
	optsDone bool
	gp       gopacket.Packet
}

// DSCP is the packet's DSCP (the upper six bits of TOS).
func (p *Packet) DSCP() uint8 { return p.TOS >> 2 }

// ECN is the packet's ECN codepoint (the lower two bits of TOS).
func (p *Packet) ECN() uint8 { return p.TOS & 3 }

// Truncated reports whether the snapshot length cut the packet short.
func (p *Packet) Truncated() bool { return p.CaptureLen < p.WireLen }

// TCPOptions parses the TCP header's options; it is parsed once per packet.
// A UDP packet returns the zero options (WScale -1).
func (p *Packet) TCPOptions() common.TCPOptions {
	if p.optsDone {
		return p.opts
	}
	p.optsDone = true
	p.opts = common.TCPOptions{WScale: -1}
	if p.TCP == nil {
		return p.opts
	}
	hl := int(p.TCP.DataOffset) * 4
	if hl > 20 && hl <= len(p.TCP.Contents) {
		p.opts = common.ParseTCPOptions(p.TCP.Contents[20:hl])
	}
	return p.opts
}

// TCPTimestamps returns the TCP timestamp option's TSval and TSecr; ok is
// false when the segment carries none.
func (p *Packet) TCPTimestamps() (val, ecr uint32, ok bool) {
	if p.TCP == nil {
		return 0, 0, false
	}
	for i := range p.TCP.Options {
		o := &p.TCP.Options[i]
		if o.OptionType == layers.TCPOptionKindTimestamps && len(o.OptionData) == 8 {
			return binary.BigEndian.Uint32(o.OptionData[0:4]), binary.BigEndian.Uint32(o.OptionData[4:8]), true
		}
	}
	return 0, 0, false
}

// SACKBlocks appends the segment's SACK blocks to dst as (left, right)
// sequence pairs, in option order (the first is the most recent, and a
// D-SACK when it lies below the cumulative ACK).
func (p *Packet) SACKBlocks(dst [][2]uint32) [][2]uint32 {
	if p.TCP == nil {
		return dst
	}
	for i := range p.TCP.Options {
		o := &p.TCP.Options[i]
		if o.OptionType != layers.TCPOptionKindSACK || len(o.OptionData)%8 != 0 {
			continue
		}
		for b := o.OptionData; len(b) >= 8; b = b[8:] {
			dst = append(dst, [2]uint32{binary.BigEndian.Uint32(b[0:4]), binary.BigEndian.Uint32(b[4:8])})
		}
	}
	return dst
}

// GoPacket decodes the record with gopacket (lazily, without copying), its
// capture info set and marked truncated when the snapshot length cut it, so
// analyzers written against gopacket.Packet, such as the live DSCP, ECN and
// bufferbloat observers in pkg/pcap, can be driven from a file. Like Data,
// it is valid only during Observe.
func (p *Packet) GoPacket() gopacket.Packet {
	if p.gp != nil {
		return p.gp
	}
	gp := gopacket.NewPacket(p.Data, p.LinkType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	md := gp.Metadata()
	md.CaptureInfo = p.ci
	md.Truncated = md.Truncated || p.Truncated()
	p.gp = gp
	return gp
}
