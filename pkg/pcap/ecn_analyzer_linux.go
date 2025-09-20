//go:build linux

// Package pcap manages packet capture and packet observations.
package pcap

import (
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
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
			ecn := v.TOS & 0x03
			a.mu.Lock()
			switch ecn {
			case 1:
				a.stats.ECT0++
			case 2:
				a.stats.ECT1++
			case 3:
				a.stats.CE++
			}
			a.mu.Unlock()
			return
		}
	}
	if l := packet.Layer(layers.LayerTypeIPv6); l != nil {
		if v, ok := l.(*layers.IPv6); ok {
			ecn := v.TrafficClass & 0x03
			a.mu.Lock()
			switch ecn {
			case 1:
				a.stats.ECT0++
			case 2:
				a.stats.ECT1++
			case 3:
				a.stats.CE++
			}
			a.mu.Unlock()
			return
		}
	}
}

func (a *ECNAnalyzer) Stats() ECNStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}
