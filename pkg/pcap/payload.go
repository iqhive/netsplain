package pcap

import "github.com/google/gopacket"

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
