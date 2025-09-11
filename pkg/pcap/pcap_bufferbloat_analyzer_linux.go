//go:build linux

package pcap

import (
	"fmt"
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

	baseRT int64
	dlRT   int64
	ulRT   int64

	lastSeq map[string]uint32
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
		lastSeq:   make(map[string]uint32),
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
	var tcpHdr *layers.TCP
	switch tl := pkt.Layer(layers.LayerTypeTCP); {
	case tl != nil:
		tcp := tl.(*layers.TCP)
		l4proto = "tcp"
		srcPort = uint16(tcp.SrcPort)
		dstPort = uint16(tcp.DstPort)
		tcpHdr = tcp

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
			if l4proto == "tcp" && tcpHdr != nil && len(tcpHdr.Payload) > 0 {
				key := fmt.Sprintf("%s:%d->%s:%d", srcIP.String(), srcPort, dstIP.String(), dstPort)
				if last, ok := a.lastSeq[key]; ok {
					if tcpHdr.Seq <= last {
						switch phase {
						case "baseline":
							a.baseRT++
						case "uplink":
							if isC2S {
								a.ulRT++
							}
							if l4proto == "tcp" && tcpHdr != nil && len(tcpHdr.Payload) > 0 {
								key := fmt.Sprintf("%s:%d->%s:%d", srcIP.String(), srcPort, dstIP.String(), dstPort)
								if last, ok := a.lastSeq[key]; ok {
									if tcpHdr.Seq <= last {
										switch phase {
										case "baseline":
											a.baseRT++
										case "uplink":
											if isC2S {
												a.ulRT++
											}
										case "downlink":
											if isS2C {
												a.dlRT++
											}
										}
									}
								}
								a.lastSeq[key] = tcpHdr.Seq + uint32(len(tcpHdr.Payload))
							}

							if l4proto == "tcp" && tcpHdr != nil && len(tcpHdr.Payload) > 0 {
								key := fmt.Sprintf("%s:%d->%s:%d", srcIP.String(), srcPort, dstIP.String(), dstPort)
								if last, ok := a.lastSeq[key]; ok {
									if tcpHdr.Seq <= last {
										switch phase {
										case "baseline":
											a.baseRT++
										case "uplink":
											if isC2S {
												a.ulRT++
											}
										case "downlink":
											if isS2C {
												a.dlRT++
											}
										}
									}
								}
								a.lastSeq[key] = tcpHdr.Seq + uint32(len(tcpHdr.Payload))
							}

						case "downlink":
							if isS2C {
								a.dlRT++
							}
						}
					}
				}
				a.lastSeq[key] = tcpHdr.Seq + uint32(len(tcpHdr.Payload))
			}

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

func pctWithRT(sent, recv, rt int64) float64 {
	if sent <= 0 {
		return 0
	}
	lost := (sent - recv) + rt
	if lost < 0 {
		lost = 0
	}
	return 100.0 * float64(lost) / float64(sent)
}

func (a *BufferbloatLossAnalyzer) BaselineLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return pctWithRT(a.baseSent, a.baseRecv, a.baseRT)
}
func (a *BufferbloatLossAnalyzer) DownlinkLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return pctWithRT(a.dlSent, a.dlRecv, a.dlRT)
}
func (a *BufferbloatLossAnalyzer) UplinkLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return pctWithRT(a.ulSent, a.ulRecv, a.ulRT)
}
