package common

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// TCP option kinds the diagnostics recognise.
const (
	TCPOptEOL       = 0
	TCPOptNOP       = 1
	TCPOptMSS       = 2
	TCPOptWScale    = 3
	TCPOptSACKOK    = 4
	TCPOptSACK      = 5
	TCPOptTimestamp = 8
	// TCPOptFastOpen is the IANA TCP Fast Open cookie option (RFC 7413).
	TCPOptFastOpen = 34
	// TCPOptExperimental carries the pre-RFC TFO option (magic 0xF989).
	TCPOptExperimental = 254
)

// TCPOptions summarises a segment's TCP options as a receiver or a router
// quoting it saw them.
type TCPOptions struct {
	MSS int `json:"mss,omitempty"`
	// WScale is the window-scale shift; -1 when the option is absent.
	WScale        int  `json:"wscale"`
	SACKPermitted bool `json:"sack_permitted,omitempty"`
	Timestamps    bool `json:"timestamps,omitempty"`
	// FastOpen is set when a TFO option (kind 34, or 254 with the TFO
	// magic) is present; FastOpenCookieLen is its cookie length (0 = a
	// cookie request) and FastOpenExperimental marks the kind-254 form.
	FastOpen             bool `json:"fast_open,omitempty"`
	FastOpenCookieLen    int  `json:"fast_open_cookie_len,omitempty"`
	FastOpenExperimental bool `json:"fast_open_experimental,omitempty"`
	// Unknown lists other option kinds seen.
	Unknown []int `json:"unknown,omitempty"`
	// Malformed is set when an option ran past the end of the header.
	Malformed bool `json:"malformed,omitempty"`
	// Summary renders the options in wire order, e.g.
	// "MSS1460,SACKOK,TS,NOP,WS10,TFO:8,NOP,NOP" (TFO:0 = cookie request).
	Summary string `json:"summary"`
}

// ParseTCPOptions decodes the options area of a TCP header (the bytes after
// the fixed 20-byte header, up to the data offset).
func ParseTCPOptions(opts []byte) TCPOptions {
	o := TCPOptions{WScale: -1}
	var parts []string
	for i := 0; i < len(opts); {
		kind := int(opts[i])
		if kind == TCPOptEOL {
			parts = append(parts, "EOL")
			break
		}
		if kind == TCPOptNOP {
			parts = append(parts, "NOP")
			i++
			continue
		}
		if i+1 >= len(opts) {
			o.Malformed = true
			break
		}
		l := int(opts[i+1])
		if l < 2 || i+l > len(opts) {
			o.Malformed = true
			break
		}
		body := opts[i+2 : i+l]
		switch {
		case kind == TCPOptMSS && len(body) == 2:
			o.MSS = int(binary.BigEndian.Uint16(body))
			parts = append(parts, fmt.Sprintf("MSS%d", o.MSS))
		case kind == TCPOptWScale && len(body) == 1:
			o.WScale = int(body[0])
			parts = append(parts, fmt.Sprintf("WS%d", o.WScale))
		case kind == TCPOptSACKOK:
			o.SACKPermitted = true
			parts = append(parts, "SACKOK")
		case kind == TCPOptSACK:
			parts = append(parts, "SACK")
		case kind == TCPOptTimestamp:
			o.Timestamps = true
			parts = append(parts, "TS")
		case kind == TCPOptFastOpen:
			o.FastOpen = true
			o.FastOpenCookieLen = len(body)
			parts = append(parts, fmt.Sprintf("TFO:%d", len(body)))
		case kind == TCPOptExperimental && len(body) >= 2 && binary.BigEndian.Uint16(body) == 0xF989:
			o.FastOpen = true
			o.FastOpenExperimental = true
			o.FastOpenCookieLen = len(body) - 2
			parts = append(parts, fmt.Sprintf("TFOexp:%d", len(body)-2))
		default:
			o.Unknown = append(o.Unknown, kind)
			parts = append(parts, fmt.Sprintf("opt%d", kind))
		}
		i += l
	}
	o.Summary = strings.Join(parts, ",")
	return o
}

// TCPHeaderInfo is a (possibly truncated) TCP header: what an ICMP error
// quotes, or what TCP_SAVED_SYN returns after the IP header.
type TCPHeaderInfo struct {
	SrcPort int    `json:"src_port"`
	DstPort int    `json:"dst_port"`
	Seq     uint32 `json:"seq"`
	// Flags, Window and HeaderLen are 0 when the quote stopped short of
	// them (an RFC 792 router quotes only 8 bytes: ports and sequence).
	Flags     uint8 `json:"flags,omitempty"`
	Window    int   `json:"window,omitempty"`
	HeaderLen int   `json:"header_len,omitempty"`
	// Options is nil when the bytes do not hold the whole header.
	Options *TCPOptions `json:"options,omitempty"`
	// PayloadLen is the number of bytes after the header present in the
	// input; -1 when the header itself is incomplete.
	PayloadLen int `json:"payload_len"`
}

// ParseTCPHeader decodes as much of a TCP header as b holds; it needs at
// least the 8 bytes of ports and sequence number.
func ParseTCPHeader(b []byte) (TCPHeaderInfo, error) {
	h := TCPHeaderInfo{PayloadLen: -1}
	if len(b) < 8 {
		return h, fmt.Errorf("tcp header: need 8 bytes, have %d", len(b))
	}
	h.SrcPort = int(binary.BigEndian.Uint16(b[0:2]))
	h.DstPort = int(binary.BigEndian.Uint16(b[2:4]))
	h.Seq = binary.BigEndian.Uint32(b[4:8])
	if len(b) < 20 {
		return h, nil
	}
	h.Flags = b[13]
	h.Window = int(binary.BigEndian.Uint16(b[14:16]))
	hl := int(b[12]>>4) * 4
	if hl < 20 {
		return h, fmt.Errorf("tcp header: data offset %d below 20", hl)
	}
	h.HeaderLen = hl
	if len(b) < hl {
		return h, nil
	}
	o := ParseTCPOptions(b[20:hl])
	h.Options = &o
	h.PayloadLen = len(b) - hl
	return h, nil
}

// errSavedSYN marks input that is not an IPv4/IPv6 + TCP SYN header.
var errSavedSYN = errors.New("saved syn: not an IPv4/IPv6 TCP header")

// ParseSavedSYN decodes what Linux's TCP_SAVED_SYN returns for an accepted
// connection: the client SYN's IP header and TCP header, without payload.
// PayloadLen (the TFO SYN data length) comes from the IP length fields.
// IPv6 extension headers are not walked: a SYN carrying them reports
// PayloadLen -1.
func ParseSavedSYN(raw []byte) (*SYNInfo, error) {
	if len(raw) < 1 {
		return nil, errSavedSYN
	}
	s := &SYNInfo{PayloadLen: -1}
	var ipHeaderLen, ipPayloadLen int
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 20 {
			return nil, errSavedSYN
		}
		ihl := int(raw[0]&0x0f) * 4
		if ihl < 20 || len(raw) < ihl || raw[9] != 6 {
			return nil, errSavedSYN
		}
		s.Family = 4
		s.DSCP, s.ECN = int(raw[1]>>2), int(raw[1]&0x03)
		s.TTL = int(raw[8])
		ipHeaderLen = ihl
		ipPayloadLen = int(binary.BigEndian.Uint16(raw[2:4])) - ihl
	case 6:
		if len(raw) < 40 {
			return nil, errSavedSYN
		}
		s.Family = 6
		tc := (binary.BigEndian.Uint16(raw[0:2]) >> 4) & 0xff
		s.DSCP, s.ECN = int(tc>>2), int(tc&0x03)
		s.TTL = int(raw[7])
		ipHeaderLen = 40
		ipPayloadLen = int(binary.BigEndian.Uint16(raw[4:6]))
		if raw[6] != 6 {
			return nil, errSavedSYN
		}
	default:
		return nil, errSavedSYN
	}
	h, err := ParseTCPHeader(raw[ipHeaderLen:])
	if err != nil {
		return nil, err
	}
	s.SrcPort, s.DstPort = h.SrcPort, h.DstPort
	s.Flags, s.Window = h.Flags, h.Window
	s.Options = h.Options
	if h.HeaderLen > 0 && ipPayloadLen >= h.HeaderLen {
		s.PayloadLen = ipPayloadLen - h.HeaderLen
	}
	s.InitialTTLGuess, s.HopsGuess = GuessInitialTTL(s.TTL)
	return s, nil
}

// GuessInitialTTL returns the smallest common initial TTL (64, 128, 255)
// at or above an observed TTL and the implied hop count; (0, 0) for 0.
func GuessInitialTTL(ttl int) (initial, hops int) {
	switch {
	case ttl <= 0:
		return 0, 0
	case ttl <= 64:
		initial = 64
	case ttl <= 128:
		initial = 128
	default:
		initial = 255
	}
	return initial, initial - ttl
}
