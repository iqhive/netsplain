//go:build !linux || !cgo

package client

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// rawSocketMSSClampProber sends SYN probes through a raw IP socket and reads
// the ICMP errors they elicit from a raw ICMP socket.
//
// Without a packet capture it cannot see the destination's SYN-ACK or RST:
// BSD-derived and Windows kernels do not hand TCP segments to raw sockets.
// The destination is therefore only recognised when it answers with an ICMP
// error (e.g. a firewall reject); otherwise probing continues up to MaxTTL.
type rawSocketMSSClampProber struct {
	sender   *rawTCPSender
	icmpConn net.PacketConn
	proto    int // IP protocol number of the ICMP flavour being read
	srcIP    net.IP
	dstIP    net.IP
}

func newPlatformMSSClampProber(srcIP, dstIP net.IP, dstPort uint16) (mssClampProber, error) {
	network, wildcard, proto := "ip4:icmp", "0.0.0.0", icmpv4Protocol
	if dstIP.To4() == nil {
		network, wildcard, proto = "ip6:ipv6-icmp", "::", icmpv6Protocol
	}

	icmpConn, err := net.ListenPacket(network, wildcard)
	if err != nil {
		return nil, fmt.Errorf("failed to create ICMP socket (MSS clamp detection needs root privileges): %w", err)
	}
	sender, err := newRawTCPSender(srcIP, dstIP)
	if err != nil {
		icmpConn.Close()
		return nil, err
	}
	return &rawSocketMSSClampProber{sender: sender, icmpConn: icmpConn, proto: proto, srcIP: srcIP, dstIP: dstIP}, nil
}

func (p *rawSocketMSSClampProber) probe(probe *mssProbe, timeout time.Duration) (*mssProbeReply, error) {
	segment := buildTCPSYNSegment(p.srcIP, p.dstIP, probe.srcPort, probe.dstPort, uint16(probe.originalMSS))
	if err := p.sender.send(segment, probe.ttl); err != nil {
		return nil, err
	}

	if err := p.icmpConn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("failed to set ICMP read deadline: %w", err)
	}
	buffer := make([]byte, 1500)
	for {
		n, from, err := p.icmpConn.ReadFrom(buffer)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return probe.timeoutReply(), nil
			}
			return nil, fmt.Errorf("ICMP read failed: %w", err)
		}

		reply, err := parseICMPResponseRawSocket(buffer[:n], from, p.proto, probe)
		if err != nil {
			continue
		}
		if reply != nil {
			return reply, nil
		}
	}
}

func (p *rawSocketMSSClampProber) Close() error {
	icmpErr := p.icmpConn.Close()
	if err := p.sender.Close(); err != nil {
		return err
	}
	return icmpErr
}

// parseICMPResponseRawSocket interprets one datagram read from the raw ICMP
// socket (proto 1 for ICMPv4, 58 for ICMPv6) as the reply to probe. It
// returns (nil, nil) for messages about other traffic.
func parseICMPResponseRawSocket(data []byte, from net.Addr, proto int, probe *mssProbe) (*mssProbeReply, error) {
	kind, quoted, err := parseICMPError(proto, data)
	if err != nil {
		return nil, err
	}
	return probe.replyFromICMP(ipFromAddr(from), kind, quoted)
}

// ipFromAddr extracts the IP of a raw socket's peer address.
func ipFromAddr(addr net.Addr) net.IP {
	if ipAddr, ok := addr.(*net.IPAddr); ok {
		return ipAddr.IP
	}
	return net.ParseIP(addr.String())
}
