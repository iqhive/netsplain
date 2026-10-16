package ui

import (
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// The throughput view adds one congestion-control line per table when a
// result carries one: per size and leg for a single size, collapsed per
// direction when several sizes agree, listed per size when they do not.
// Results without congestion control render no line.
func TestFormatThroughputTableCongestionLine(t *testing.T) {
	m := bareModel()
	cubic := &common.CongestionControl{Algorithm: "cubic", Side: common.CCSideClient, Source: common.CCSourceSocket}
	reno := &common.CongestionControl{Algorithm: "reno", Side: common.CCSideClient, Source: common.CCSourceSocket}
	old := &common.CongestionControl{Side: common.CCSideServer, Source: common.CCSourceUnknown, Detail: common.DetailOlderServer}
	leg := func(size common.TestSize, up, down *common.CongestionControl) common.TestResult {
		return common.TestResult{
			Type: common.TCPTest, Size: size, MeanThroughput: 900, CongestionControl: up,
			Download: &common.TestResult{Type: common.TCPTest, Direction: common.DirectionDownload, Size: size, MeanThroughput: 800, CongestionControl: down},
		}
	}

	table := m.formatThroughputTable(common.TCPTest, []common.TestResult{leg(common.LargeTest, cubic, old)})
	if !strings.Contains(table, "Congestion control: Large Up cubic (client), Large Down unknown (old server)\n") {
		t.Errorf("single size:\n%s", table)
	}

	table = m.formatThroughputTable(common.TCPTest, []common.TestResult{leg(common.SmallTest, cubic, old), leg(common.LargeTest, cubic, old)})
	if !strings.Contains(table, "Congestion control: Up cubic (client), Down unknown (old server)\n") {
		t.Errorf("agreeing sizes must collapse:\n%s", table)
	}

	table = m.formatThroughputTable(common.TCPTest, []common.TestResult{leg(common.SmallTest, cubic, old), leg(common.LargeTest, reno, old)})
	if !strings.Contains(table, "Congestion control: Small Up cubic (client), Small Down unknown (old server), Large Up reno (client), Large Down unknown (old server)\n") {
		t.Errorf("disagreeing sizes must be listed:\n%s", table)
	}

	lib := &common.CongestionControl{Algorithm: "newreno", Side: common.CCSideClient, Source: common.CCSourceLibrary, Detail: "quic-go v0.62.0"}
	table = m.formatThroughputTable(common.QUICTest, []common.TestResult{{Type: common.QUICTest, Size: common.LargeTest, MeanThroughput: 800, CongestionControl: lib}})
	if !strings.Contains(table, "Congestion control: Large Up newreno (client)\n") {
		t.Errorf("one-way QUIC:\n%s", table)
	}

	table = m.formatThroughputTable(common.TCPTest, []common.TestResult{leg(common.LargeTest, nil, nil)})
	if strings.Contains(table, "Congestion control") {
		t.Errorf("no CC must mean no line:\n%s", table)
	}
}

// An MP-QUIC result (e.g. from a remote API) renders as a throughput table
// in the grouped view rather than as a raw result dump.
func TestFormatGroupedResultsMPQUIC(t *testing.T) {
	m := bareModel()
	m.testResults = []common.TestResult{{Type: common.MPQUICTest, Size: common.LargeTest, MeanThroughput: 15, MinThroughput: 14, MaxThroughput: 16}}
	out := m.formatGroupedResults()
	if !strings.Contains(out, "MP-QUIC Results:") || !strings.Contains(out, "Min (Mbps)") {
		t.Errorf("MP-QUIC grouped view:\n%s", out)
	}
}
