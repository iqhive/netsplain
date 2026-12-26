package analyze

import (
	"encoding/binary"
	"net/netip"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/iqhive/netsplain/pkg/pcap"
)

// LinkTypeLinuxSLL2 is the Linux "cooked" v2 link type (any-device
// captures by newer libpcap). gopacket v1.1.19 does not know it, and its
// LinkType is 8 bits wide, so the decoder takes link types as uint32: the
// pcap reader reads them from the file header itself, and a pcapng
// interface's 20 (what pcapgo truncates 276 to; 20 is unassigned) is read
// as SLL2.
const LinkTypeLinuxSLL2 uint32 = 276

// decodeResult says whether a record reached the analyzers and, if not,
// why; the counts end up in the report's notes.
type decodeResult uint8

const (
	decodedOK decodeResult = iota
	// undecodedNonIP: an unknown link type, or neither IPv4 nor IPv6.
	undecodedNonIP
	// undecodedFragment: a non-first IP fragment (no transport header).
	undecodedFragment
	// undecodedTruncated: the captured bytes stop inside the IP or
	// transport header.
	undecodedTruncated
	// undecodedProto: neither TCP nor UDP (ICMP and the like).
	undecodedProto
	// undecodedMalformed: a header that contradicts itself.
	undecodedMalformed
	decodeResults
)

// decoder holds the layers reused for every record.
type decoder struct {
	eth   layers.Ethernet
	dot1q layers.Dot1Q
	ip4   layers.IPv4
	ip6   layers.IPv6
	tcp   layers.TCP
	udp   layers.UDP
}

const (
	etherTypeIPv4  = 0x0800
	etherTypeIPv6  = 0x86dd
	etherTypeDot1Q = 0x8100
	etherTypeQinQ  = 0x88a8
	// etherTypeQinQOld is the pre-standard 802.1ad tag some switches use.
	etherTypeQinQOld = 0x9100
)

// decode fills p from one record. p is reset first; on any result other
// than decodedOK it must not be handed to the analyzers.
func (d *decoder) decode(p *Packet, data []byte, ci gopacket.CaptureInfo, link uint32) decodeResult {
	*p = Packet{}
	p.Timestamp = ci.Timestamp
	p.CaptureLen = len(data)
	p.WireLen = max(ci.Length, len(data))
	p.Data = data
	p.LinkType = layers.LinkType(link)
	p.ci = ci

	ip, res := d.link(p, data, link)
	if res != decodedOK {
		return res
	}
	if len(ip) < 1 {
		return undecodedTruncated
	}
	var (
		proto     layers.IPProtocol
		transport []byte
		// declared is the IP payload length the header states, -1 when
		// it states none (TSO/GSO).
		declared int
	)
	switch ip[0] >> 4 {
	case 4:
		proto, transport, declared, res = d.ipv4(p, ip)
	case 6:
		proto, transport, declared, res = d.ipv6(p, ip)
	default:
		return undecodedNonIP
	}
	if res != decodedOK {
		return res
	}
	switch proto {
	case layers.IPProtocolTCP:
		return d.transportTCP(p, transport, declared)
	case layers.IPProtocolUDP:
		return d.transportUDP(p, transport, declared)
	}
	return undecodedProto
}

// link strips the link-layer header and any VLAN tags, returning the IP
// header and what follows.
func (d *decoder) link(p *Packet, data []byte, link uint32) ([]byte, decodeResult) {
	var etherType uint16
	var rest []byte
	switch link {
	case uint32(layers.LinkTypeEthernet):
		if d.eth.DecodeFromBytes(data, gopacket.NilDecodeFeedback) != nil {
			return nil, undecodedTruncated
		}
		etherType, rest = uint16(d.eth.EthernetType), d.eth.Payload
		if d.eth.EthernetType == layers.EthernetTypeLLC {
			return nil, undecodedNonIP
		}
	case uint32(layers.LinkTypeLinuxSLL):
		// Parsed by hand: layers.LinuxSLL slices the address by its
		// length field without checking it against the 8 bytes it has.
		if len(data) < 16 {
			return nil, undecodedTruncated
		}
		etherType, rest = binary.BigEndian.Uint16(data[14:16]), data[16:]
	case LinkTypeLinuxSLL2:
		if len(data) < 20 {
			return nil, undecodedTruncated
		}
		etherType, rest = binary.BigEndian.Uint16(data[0:2]), data[20:]
	case uint32(layers.LinkTypeNull), uint32(layers.LinkTypeLoop):
		// A 4-byte address family in the writer's byte order, whose IPv6
		// value differs between BSDs: the IP version nibble is clearer.
		if len(data) < 4 {
			return nil, undecodedTruncated
		}
		return data[4:], decodedOK
	case uint32(layers.LinkTypeRaw), 12, 14, uint32(layers.LinkTypeIPv4), uint32(layers.LinkTypeIPv6):
		return data, decodedOK
	default:
		return nil, undecodedNonIP
	}
	for etherType == etherTypeDot1Q || etherType == etherTypeQinQ || etherType == etherTypeQinQOld {
		if d.dot1q.DecodeFromBytes(rest, gopacket.NilDecodeFeedback) != nil {
			return nil, undecodedTruncated
		}
		p.VLANs++
		etherType, rest = uint16(d.dot1q.Type), d.dot1q.Payload
	}
	if etherType != etherTypeIPv4 && etherType != etherTypeIPv6 {
		return nil, undecodedNonIP
	}
	return rest, decodedOK
}

func (d *decoder) ipv4(p *Packet, b []byte) (layers.IPProtocol, []byte, int, decodeResult) {
	if len(b) < 20 {
		return 0, nil, 0, undecodedTruncated
	}
	rawLen := int(binary.BigEndian.Uint16(b[2:4]))
	ihl := int(b[0]&0x0f) * 4
	if ihl > len(b) {
		return 0, nil, 0, undecodedTruncated
	}
	// A total length of 0 is a super-segment's (TSO, or IPv4 BIG TCP above
	// 64 KB): the packet is all that was captured. gopacket would put that
	// length into 16 bits and cut the payload to what is left of it, so it
	// is given the header alone.
	packet := b
	if rawLen == 0 {
		packet = b[:ihl]
	}
	if d.ip4.DecodeFromBytes(packet, gopacket.NilDecodeFeedback) != nil {
		return 0, nil, 0, undecodedMalformed
	}
	ip := &d.ip4
	if rawLen == 0 {
		ip.Length, ip.Payload = 0, b[ihl:]
	}
	p.IPv4 = ip
	p.IPVersion = 4
	p.Src = netip.AddrFrom4([4]byte(b[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
	p.TTL, p.TOS, p.IPID = ip.TTL, ip.TOS, ip.Id
	p.DF = ip.Flags&layers.IPv4DontFragment != 0
	p.Fragment = ip.Flags&layers.IPv4MoreFragments != 0 || ip.FragOffset != 0
	if ip.FragOffset != 0 {
		return 0, nil, 0, undecodedFragment
	}
	declared := -1
	if rawLen != 0 {
		declared = rawLen - ihl
	}
	return ip.Protocol, ip.Payload, declared, decodedOK
}

func (d *decoder) ipv6(p *Packet, b []byte) (layers.IPProtocol, []byte, int, decodeResult) {
	if len(b) < 40 {
		return 0, nil, 0, undecodedTruncated
	}
	// Filled by hand: layers.IPv6 rejects a zero payload length without a
	// jumbo option, which a GSO super-segment may carry, and walks only
	// the hop-by-hop header.
	ip := &d.ip6
	ip.Version = b[0] >> 4
	ip.TrafficClass = uint8(binary.BigEndian.Uint16(b[0:2]) >> 4)
	ip.FlowLabel = binary.BigEndian.Uint32(b[0:4]) & 0x000fffff
	ip.Length = binary.BigEndian.Uint16(b[4:6])
	ip.NextHeader = layers.IPProtocol(b[6])
	ip.HopLimit = b[7]
	ip.SrcIP, ip.DstIP = b[8:24], b[24:40]
	ip.HopByHop = nil
	ip.Contents, ip.Payload = b[:40], b[40:]
	p.IPv6 = ip
	p.IPVersion = 6
	p.Src = netip.AddrFrom16([16]byte(b[8:24])).Unmap()
	p.Dst = netip.AddrFrom16([16]byte(b[24:40])).Unmap()
	p.TTL, p.TOS = ip.HopLimit, ip.TrafficClass

	next, off := b[6], 40
walk:
	for {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(b) < off+2 {
				return 0, nil, 0, undecodedTruncated
			}
			next, off = b[off], off+(int(b[off+1])+1)*8
		case 44: // fragment
			if len(b) < off+8 {
				return 0, nil, 0, undecodedTruncated
			}
			fragOff := binary.BigEndian.Uint16(b[off+2:off+4]) >> 3
			more := b[off+3]&1 != 0
			// An atomic fragment (offset 0, no more) is a whole packet.
			p.Fragment = fragOff != 0 || more
			if fragOff != 0 {
				return 0, nil, 0, undecodedFragment
			}
			next, off = b[off], off+8
		default:
			break walk
		}
	}
	if off > len(b) {
		return 0, nil, 0, undecodedTruncated
	}
	declared := -1
	if ip.Length != 0 {
		declared = int(ip.Length) - (off - 40)
		if declared < 0 {
			return 0, nil, 0, undecodedMalformed
		}
	}
	transport := b[off:]
	if declared >= 0 && len(transport) > declared {
		// Ethernet padding or a trailer after the packet.
		transport = transport[:declared]
	}
	return layers.IPProtocol(next), transport, declared, decodedOK
}

func (d *decoder) transportTCP(p *Packet, b []byte, declared int) decodeResult {
	if len(b) < 20 || int(b[12]>>4)*4 > len(b) {
		return undecodedTruncated
	}
	hl := int(b[12]>>4) * 4
	if hl < 20 {
		return undecodedMalformed
	}
	// An option that runs past the header is reported as an error after
	// the ports, flags, contents and payload are set; the options parsed
	// so far are kept and the rest of the header is still sound.
	_ = d.tcp.DecodeFromBytes(b, gopacket.NilDecodeFeedback)
	t := &d.tcp
	p.TCP = t
	p.SrcPort, p.DstPort = uint16(t.SrcPort), uint16(t.DstPort)
	n := pcap.WirePayloadLen(len(t.Payload), len(p.Data), p.ci)
	if declared >= 0 && declared >= hl && n > declared-hl {
		// The wire length counted an FCS or trailer.
		n = declared - hl
	}
	p.PayloadLen = n
	p.Payload = t.Payload[:min(len(t.Payload), n)]
	return decodedOK
}

func (d *decoder) transportUDP(p *Packet, b []byte, declared int) decodeResult {
	if len(b) < 8 {
		return undecodedTruncated
	}
	if d.udp.DecodeFromBytes(b, gopacket.NilDecodeFeedback) != nil {
		return undecodedMalformed
	}
	u := &d.udp
	p.UDP = u
	p.SrcPort, p.DstPort = uint16(u.SrcPort), uint16(u.DstPort)
	n := pcap.WirePayloadLen(len(u.Payload), len(p.Data), p.ci)
	if declared >= 8 && n > declared-8 {
		n = declared - 8
	}
	if u.Length >= 8 && n > int(u.Length)-8 {
		n = int(u.Length) - 8
	}
	if p.Fragment && u.Length >= 8 {
		// The first fragment carries the datagram's UDP header, whose
		// length is the whole datagram's: the unit the analyzers count.
		n = int(u.Length) - 8
	}
	p.PayloadLen = n
	p.Payload = u.Payload[:min(len(u.Payload), n)]
	return decodedOK
}
