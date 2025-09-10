//go:build linux

package pcap

import (
	"net"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type BufferbloatLossAnalyzer struct {
	mu        sync.Mutex
	clientIP  net.IP
	serverIP  net.IP
	tcpPort   int
	udpPort   int
	quicPort  int
	protoLoad string
	protoTest string
	phase     string

	baseSent int64
	baseRecv int64
	dlSent   int64
	dlRecv   int64
	ulSent   int64
	ulRecv   int64
}

func NewBufferbloatLossAnalyzer(clientIP, serverIP net.IP, tcpPort, udpPort, quicPort int, protoLoad, protoTest string) *BufferbloatLossAnalyzer {
	return &BufferbloatLossAnalyzer{
		clientIP:  clientIP,
		serverIP:  serverIP,
		tcpPort:   tcpPort,
		udpPort:   udpPort,
		quicPort:  quicPort,
		protoLoad: protoLoad,
		protoTest: protoTest,
	}
}

func (a *BufferbloatLossAnalyzer) StartBaseline() {
	a.mu.Lock()
	a.phase = "baseline"
	a.mu.Unlock()
}
func (a *BufferbloatLossAnalyzer) StartDownlink() {
	a.mu.Lock()
	a.phase = "downlink"
	a.mu.Unlock()
}
func (a *BufferbloatLossAnalyzer) StartUplink() {
	a.mu.Lock()
	a.phase = "uplink"
	a.mu.Unlock()
}
func (a *BufferbloatLossAnalyzer) EndPhase() {
	a.mu.Lock()
	a.phase = ""
	a.mu.Unlock()
}

func (a *BufferbloatLossAnalyzer) Observe(pkt gopacket.Packet) {
	a.mu.Lock()
	phase := a.phase
	a.mu.Unlock()
	if phase == "" {
		return
	}

	var srcIP, dstIP net.IP
	switch l := pkt.Layer(layers.LayerTypeIPv4); {
	case l != nil:
		ip := l.(*layers.IPv4)
		srcIP = ip.SrcIP
		dstIP = ip.DstIP

	default:
		switch l := pkt.Layer(layers.LayerTypeIPv6); {
		case l != nil:
			ip := l.(*layers.IPv6)
			srcIP = ip.SrcIP
			dstIP = ip.DstIP

		default:
			return
		}
	}

	var l4proto string
	var srcPort, dstPort uint16
	switch tl := pkt.Layer(layers.LayerTypeTCP); {
	case tl != nil:
		tcp := tl.(*layers.TCP)
		l4proto = "tcp"
		srcPort = uint16(tcp.SrcPort)
		dstPort = uint16(tcp.DstPort)

	default:
		switch ul := pkt.Layer(layers.LayerTypeUDP); {
		case ul != nil:
			udp := ul.(*layers.UDP)
			l4proto = "udp"
			srcPort = uint16(udp.SrcPort)
			dstPort = uint16(udp.DstPort)

		default:
			return
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	isC2S := srcIP.Equal(a.clientIP) && dstIP.Equal(a.serverIP)
	isS2C := srcIP.Equal(a.serverIP) && dstIP.Equal(a.clientIP)

	if phase == "baseline" {
		switch {
		case a.protoTest == "tcp" || a.protoTest == "tls":
			if l4proto == "tcp" && (int(dstPort) == a.tcpPort || int(srcPort) == a.tcpPort) {
				switch {
				case isC2S:
					a.baseSent++

				case isS2C:
					a.baseRecv++
				}
			}

		default:
			if l4proto == "udp" && (int(dstPort) == a.quicPort || int(srcPort) == a.quicPort) {
				switch {
				case isC2S:
					a.baseSent++

				case isS2C:
					a.baseRecv++
				}
			}
		}
		return
	}

	switch a.protoLoad {
	case "tcp":
		if l4proto != "tcp" {
			return
		}
		if !(int(dstPort) == a.tcpPort || int(srcPort) == a.tcpPort) {
			return
		}
	case "udp":
		if l4proto != "udp" {
			return
		}
		if !(int(dstPort) == a.udpPort || int(srcPort) == a.udpPort) {
			return
		}
	case "quic", "":
		if l4proto != "udp" {
			return
		}
		if !(int(dstPort) == a.quicPort || int(srcPort) == a.quicPort) {
			return
		}
	}

	switch {
	case phase == "uplink":
		switch {
		case isC2S:
			a.ulSent++

		case isS2C:
			a.ulRecv++
		}

	case phase == "downlink":
		switch {
		case isS2C:
			a.dlRecv++

		case isC2S:
			a.dlSent++
		}
	}
}

func pct(sent, recv int64) float64 {
	if sent <= 0 {
		return 0
	}
	lost := sent - recv
	if lost < 0 {
		lost = 0
	}
	return 100.0 * float64(lost) / float64(sent)
}

func (a *BufferbloatLossAnalyzer) BaselineLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return pct(a.baseSent, a.baseRecv)
}
func (a *BufferbloatLossAnalyzer) DownlinkLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return pct(a.dlSent, a.dlRecv)
}
func (a *BufferbloatLossAnalyzer) UplinkLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return pct(a.ulSent, a.ulRecv)
}
