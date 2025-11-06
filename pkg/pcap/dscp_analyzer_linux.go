//go:build linux

// Package pcap manages packet capture and packet observations.
package pcap

import (
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type DSCPAnalyzer struct {
	mu   sync.Mutex
	hist map[int]uint64
}

func NewDSCPAnalyzer() *DSCPAnalyzer {
	return &DSCPAnalyzer{hist: make(map[int]uint64)}
}

func (a *DSCPAnalyzer) Observe(packet gopacket.Packet) {
	if packet == nil {
		return
	}
	if l := packet.Layer(layers.LayerTypeIPv4); l != nil {
		if v, ok := l.(*layers.IPv4); ok {
			dscp := int(v.TOS >> 2)
			a.mu.Lock()
			a.hist[dscp]++
			a.mu.Unlock()
			return
		}
	}
	if l := packet.Layer(layers.LayerTypeIPv6); l != nil {
		if v, ok := l.(*layers.IPv6); ok {
			dscp := int(v.TrafficClass >> 2)
			a.mu.Lock()
			a.hist[dscp]++
			a.mu.Unlock()
			return
		}
	}
}

func (a *DSCPAnalyzer) Histogram() map[int]uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[int]uint64, len(a.hist))
	for k, v := range a.hist {
		out[k] = v
	}
	return out
}
