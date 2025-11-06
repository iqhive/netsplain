//go:build !linux

package pcap

type DSCPAnalyzer struct{}

func NewDSCPAnalyzer() *DSCPAnalyzer { return &DSCPAnalyzer{} }

func (a *DSCPAnalyzer) Histogram() map[int]uint64 { return map[int]uint64{} }
