//go:build !linux

package pcap

type ECNStats struct {
	ECT0 uint64
	ECT1 uint64
	CE   uint64
}

type ECNAnalyzer struct{}

func (a *ECNAnalyzer) Stats() ECNStats { return ECNStats{} }
