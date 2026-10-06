package pcap

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TCPPayloadLen is the payload length of tcp, a layer of pkt, as it was on
// the wire. A capture with a short snapshot length (HeaderSnapLen) keeps
// only the first bytes of each packet, so len(tcp.Payload) is what was
// captured, not what was sent; the bytes cut off are the difference between
// the packet's original and captured lengths. A packet that was not cut
// short is unchanged: its payload is already trimmed to the IP length, which
// drops Ethernet padding.
func TCPPayloadLen(pkt gopacket.Packet, tcp *layers.TCP) int {
	if tcp == nil {
		return 0
	}
	n := len(tcp.Payload)
	if pkt == nil {
		return n
	}
	md := pkt.Metadata()
	if md == nil {
		return n
	}
	return WirePayloadLen(n, len(pkt.Data()), md.CaptureInfo)
}

// WirePayloadLen is the wire length of a payload of which payloadLen bytes
// were captured, in a record of dataLen bytes described by ci: the bytes
// the snapshot length cut off (ci.Length - ci.CaptureLength) were all
// payload, since a headers-only capture keeps every header whole. The
// difference is only trusted when ci describes this data (CaptureLength ==
// dataLen); otherwise, or for a packet that was not cut short, payloadLen
// is returned unchanged.
func WirePayloadLen(payloadLen, dataLen int, ci gopacket.CaptureInfo) int {
	if missing := ci.Length - ci.CaptureLength; missing > 0 && ci.CaptureLength == dataLen {
		return payloadLen + missing
	}
	return payloadLen
}
