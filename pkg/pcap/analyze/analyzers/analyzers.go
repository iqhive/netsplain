// Package analyzers registers capture analyzers in report order.
package analyzers

import (
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/handshake"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/marking"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/pathdiff"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/tcploss"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/udpseq"
)

// Single returns a factory per single-capture analyzer, in report order.
func Single() []analyze.Factory {
	return []analyze.Factory{
		tcploss.Factory,
		handshake.Factory,
		marking.Factory,
		udpseq.Factory,
	}
}

// Pair returns a factory per pair analyzer, in report order.
func Pair() []analyze.PairFactory {
	return []analyze.PairFactory{
		pathdiff.Factory,
	}
}
