// Package pcap manages packet capture and packet observations.
package pcap

import (
	"net"
	"net/netip"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// BufferbloatLossAnalyzer estimates packet loss for the bufferbloat test
// phases from a one-sided packet capture.
//
// Loss model: for TCP flows, loss is the fraction of data segments (segments
// carrying payload) in the phase's offered direction that were
// retransmissions, i.e. whose sequence number falls below the next expected
// sequence number already seen for that flow. The offered direction is
// client-to-server for the uplink phase, server-to-client for the downlink
// phase, and either direction of the probe flow for the baseline phase.
//
// For UDP and QUIC flows a one-sided capture carries no sequence information
// the analyzer can interpret, so it cannot measure loss and reports 0 for
// those phases.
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

	// Per-phase TCP counters cover data-bearing segments in the offered
	// direction, including retransmissions. Byte counters measure loss share:
	// TSO/GRO can coalesce original data while retransmissions stay MSS-sized,
	// so segment counts alone are not comparable.
	baseData, baseRT   int64
	dlData, dlRT       int64
	ulData, ulRT       int64
	baseBytes, baseRTB int64
	dlBytes, dlRTB     int64
	ulBytes, ulRTB     int64

	// lastSeq maps a TCP flow to the next expected sequence number
	// (highest observed seq + payload length).
	lastSeq map[flowKey]uint32
}

// flowKey identifies one direction of a TCP flow. It is a comparable struct
// rather than a formatted string: building a string key per segment cost a
// fmt.Sprintf and two IP formattings in the capture hot path.
type flowKey struct {
	src, dst     netip.Addr
	sport, dport uint16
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
		lastSeq:   make(map[flowKey]uint32),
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
	if !isC2S && !isS2C {
		return
	}

	if !a.flowMatchesPhase(phase, l4proto, srcPort, dstPort) {
		return
	}

	if l4proto != "tcp" || tcpHdr == nil {
		return
	}
	payloadLen := TCPPayloadLen(pkt, tcpHdr)
	if payloadLen == 0 {
		return
	}

	rtBytes := a.noteTCPSegment(srcIP, dstIP, srcPort, dstPort, tcpHdr.Seq, uint32(payloadLen))
	rt := rtBytes > 0
	size := int64(payloadLen)

	switch phase {
	case "baseline":

		a.baseData++
		a.baseBytes += size
		a.baseRTB += rtBytes
		if rt {
			a.baseRT++
		}
	case "uplink":
		if isC2S {
			a.ulData++
			a.ulBytes += size
			a.ulRTB += rtBytes
			if rt {
				a.ulRT++
			}
		}
	case "downlink":
		if isS2C {
			a.dlData++
			a.dlBytes += size
			a.dlRTB += rtBytes
			if rt {
				a.dlRT++
			}
		}
	}
}

// flowMatchesPhase reports whether a packet with the given transport protocol
// and ports belongs to the flow measured in phase: the probe flow (protoTest)
// during baseline, the load flow (protoLoad) during uplink/downlink.
func (a *BufferbloatLossAnalyzer) flowMatchesPhase(phase, l4proto string, srcPort, dstPort uint16) bool {
	onPort := func(port int) bool {
		return port > 0 && (int(dstPort) == port || int(srcPort) == port)
	}

	if phase == "baseline" {
		if a.protoTest == "tcp" || a.protoTest == "tls" {
			return l4proto == "tcp" && onPort(a.tcpPort)
		}
		return l4proto == "udp" && onPort(a.quicPort)
	}

	switch a.protoLoad {
	case "tcp":
		return l4proto == "tcp" && onPort(a.tcpPort)
	case "udp":
		return l4proto == "udp" && onPort(a.udpPort)
	case "quic", "":
		return l4proto == "udp" && onPort(a.quicPort)
	}
	return false
}

// noteTCPSegment records a TCP data segment (sequence number seq, size
// payload bytes) against its flow and returns
// how many of its payload bytes were retransmitted: the bytes below the next
// expected sequence number for the flow (0 for an in-order segment, which
// starts exactly at the next expected sequence).
//
// Comparison is done modulo 2^32 so sequence-number wraparound is handled: a
// sequence more than 2^31 behind the expected value is treated as a wrap (or
// a new connection reusing the 4-tuple) rather than a retransmission. The
// expected sequence never moves backwards, so a burst of retransmissions is
// counted in full. It must be called with a.mu held.
func (a *BufferbloatLossAnalyzer) noteTCPSegment(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, size uint32) int64 {
	src, _ := netip.AddrFromSlice(srcIP)
	dst, _ := netip.AddrFromSlice(dstIP)
	key := flowKey{src: src.Unmap(), dst: dst.Unmap(), sport: srcPort, dport: dstPort}
	end := seq + size

	last, ok := a.lastSeq[key]
	if !ok {
		a.lastSeq[key] = end
		return 0
	}

	// int32 of the modular difference is negative iff seq is behind last by
	// less than 2^31.
	var rtBytes int64
	if int32(seq-last) < 0 {
		behind := last - seq
		if behind > size {
			behind = size
		}
		rtBytes = int64(behind)
	}
	if int32(end-last) > 0 {
		a.lastSeq[key] = end
	}
	return rtBytes
}

// lossPct returns the percentage of offered payload bytes that were
// retransmitted.
func lossPct(dataBytes, rtBytes int64) float64 {
	if dataBytes <= 0 {
		return 0
	}
	return 100.0 * float64(rtBytes) / float64(dataBytes)
}

// BaselineLossPct reports the baseline-phase loss estimate: the percentage
// of TCP data segments on the probe flow (either direction) that were
// retransmissions. It is 0 when the probe protocol is QUIC/UDP, whose loss a
// one-sided capture cannot measure.
func (a *BufferbloatLossAnalyzer) BaselineLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return lossPct(a.baseBytes, a.baseRTB)
}

// DownlinkLossPct reports the downlink-phase loss estimate: the percentage
// of server-to-client TCP data segments on the load flow that were
// retransmissions. It is 0 when the load protocol is UDP/QUIC, whose loss a
// one-sided capture cannot measure.
func (a *BufferbloatLossAnalyzer) DownlinkLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return lossPct(a.dlBytes, a.dlRTB)
}

// UplinkLossPct reports the uplink-phase loss estimate: the percentage of
// client-to-server TCP data segments on the load flow that were
// retransmissions. It is 0 when the load protocol is UDP/QUIC, whose loss a
// one-sided capture cannot measure.
func (a *BufferbloatLossAnalyzer) UplinkLossPct() float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return lossPct(a.ulBytes, a.ulRTB)
}
