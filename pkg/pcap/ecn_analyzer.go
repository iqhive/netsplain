package pcap

import (
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ECN codepoints in the two low-order bits of the IPv4 TOS / IPv6 Traffic
// Class octet (RFC 3168 section 5).
const (
	ecnNotECT = 0
	ecnECT1   = 1
	ecnECT0   = 2
	ecnCE     = 3
)

type ECNStats struct {
	ECT0 uint64
	ECT1 uint64
	CE   uint64
}

type ECNAnalyzer struct {
	stats ECNStats
	mu    sync.Mutex
}

func (a *ECNAnalyzer) Observe(packet gopacket.Packet) {
	if packet == nil {
		return
	}
	if l := packet.Layer(layers.LayerTypeIPv4); l != nil {
		if v, ok := l.(*layers.IPv4); ok {
			a.count(v.TOS & 0x03)
			return
		}
	}
	if l := packet.Layer(layers.LayerTypeIPv6); l != nil {
		if v, ok := l.(*layers.IPv6); ok {
			a.count(v.TrafficClass & 0x03)
			return
		}
	}
}

// count tallies one packet by its ECN codepoint.
func (a *ECNAnalyzer) count(ecn uint8) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch ecn {
	case ecnECT1:
		a.stats.ECT1++
	case ecnECT0:
		a.stats.ECT0++
	case ecnCE:
		a.stats.CE++
	case ecnNotECT:
	}
}

func (a *ECNAnalyzer) Stats() ECNStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}
