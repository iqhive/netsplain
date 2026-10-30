// Package analyzers registers capture analyzers in report order.
package analyzers

import (
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/handshake"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/marking"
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

func Pair() []analyze.PairFactory {
	// TODO: Compare packet headers and losses between the two capture points.
	return []analyze.PairFactory{}
}
