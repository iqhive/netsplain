package analyzetest

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// UDPStamp is the leading bytes of a netsplain UDP test datagram of
// payloadLen bytes: [0:4] sequence number, [4:8] FlagUDPTimestamp |
// FlagUDPChecksum, [8:16] the send time (UnixNano), [16:20] a zero CRC
// (analyzers do not check it; the payload is not captured). A datagram
// shorter than the header gets the header's first payloadLen bytes.
func UDPStamp(seq uint32, sent time.Time, payloadLen int) []byte {
	b := make([]byte, common.UDPDataHeaderLen)
	binary.BigEndian.PutUint32(b[0:4], seq)
	binary.BigEndian.PutUint32(b[4:8], common.FlagUDPTimestamp|common.FlagUDPChecksum)
	binary.BigEndian.PutUint64(b[8:16], uint64(sent.UnixNano()))
	return b[:min(len(b), max(payloadLen, 0))]
}

// UDP writes a datagram from src to dst at the clock's time: payload is
// its leading bytes, wireLen its payload length on the wire (at least
// len(payload)). Of the SegOptions, TOS and TTL apply.
func (c *Capture) UDP(src, dst netip.AddrPort, payload []byte, wireLen int, o ...SegOption) {
	c.t.Helper()
	s := Segment{Src: src, Dst: dst, DF: true, Payload: payload, PayloadLen: max(wireLen, len(payload))}
	for _, f := range o {
		f(&s)
	}
	c.Write(s)
}
