//go:build !linux

package pcap

import "net"

type BufferbloatLossAnalyzer struct{}

func NewBufferbloatLossAnalyzer(_ net.IP, _ net.IP, _ int, _ int, _ int, _ string, _ string) *BufferbloatLossAnalyzer {
	return &BufferbloatLossAnalyzer{}
}
func (a *BufferbloatLossAnalyzer) StartBaseline()           {}
func (a *BufferbloatLossAnalyzer) StartDownlink()           {}
func (a *BufferbloatLossAnalyzer) StartUplink()             {}
func (a *BufferbloatLossAnalyzer) EndPhase()                {}
func (a *BufferbloatLossAnalyzer) Observe(_ any)            {}
func (a *BufferbloatLossAnalyzer) BaselineLossPct() float64 { return 0 }
func (a *BufferbloatLossAnalyzer) DownlinkLossPct() float64 { return 0 }
func (a *BufferbloatLossAnalyzer) UplinkLossPct() float64   { return 0 }
