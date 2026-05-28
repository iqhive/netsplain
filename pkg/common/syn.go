package common

import (
	"encoding/binary"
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
