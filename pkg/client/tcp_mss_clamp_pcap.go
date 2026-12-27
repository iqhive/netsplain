//go:build linux && cgo

package client

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	nspcap "github.com/iqhive/netsplain/pkg/pcap"
)

// pcapMSSClampProber sends SYN probes through a raw IP socket (so they carry
// a proper link-layer header and actually leave the host) and watches the
// answers with a pcap capture: ICMP errors from intermediate hops and the
// SYN-ACK or RST from the destination.
type pcapMSSClampProber struct {
	sender *rawTCPSender
	handle *pcap.Handle
	srcIP  net.IP
	dstIP  net.IP
}

func newPlatformMSSClampProber(srcIP, dstIP net.IP, dstPort uint16) (mssClampProber, error) {
	handle, err := openMSSClampCapture(srcIP, dstIP, dstPort)
	if err != nil {
		return nil, err
	}
	sender, err := newRawTCPSender(srcIP, dstIP)
	if err != nil {
		handle.Close()
		return nil, err
	}
	return &pcapMSSClampProber{sender: sender, handle: handle, srcIP: srcIP, dstIP: dstIP}, nil
}

// openMSSClampCapture opens a capture on the interface that leads to dstIP,
// filtered down to the packets a probe can elicit.
func openMSSClampCapture(srcIP, dstIP net.IP, dstPort uint16) (*pcap.Handle, error) {
	device, err := pcapDeviceForPath(srcIP, dstIP)
	if err != nil {
		return nil, err
	}
	return openPromptCapture(device, fmt.Sprintf("icmp or icmp6 or (tcp and src host %s and src port %d)", dstIP, dstPort))
}

// openPromptCapture opens a capture that hands packets over as they arrive.
// By default libpcap collects them for up to the read timeout, which is as
// long as some callers look.
func openPromptCapture(device, filter string) (*pcap.Handle, error) {
	inactive, err := pcap.NewInactiveHandle(device)
	if err != nil {
		return nil, fmt.Errorf("failed to open capture device %s: %w", device, err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(1600); err != nil {
		return nil, fmt.Errorf("failed to set capture snap length: %w", err)
	}

	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, fmt.Errorf("failed to set capture immediate mode: %w", err)
	}
	if err := inactive.SetTimeout(100 * time.Millisecond); err != nil {
		return nil, fmt.Errorf("failed to set capture timeout: %w", err)
	}

	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("failed to open capture on %s (this needs root or CAP_NET_RAW): %w", device, err)
	}

	if err := handle.SetBPFFilter(filter); err != nil {
		handle.Close()
		return nil, fmt.Errorf("failed to set BPF filter %q: %w", filter, err)
	}
	return handle, nil
}

// pcapDeviceForPath returns the capture device that traffic from local to
// remote goes through.
func pcapDeviceForPath(local, remote net.IP) (string, error) {
	from, ok := netip.AddrFromSlice(local)
	to, ok2 := netip.AddrFromSlice(remote)
	if !ok || !ok2 {
		return "", fmt.Errorf("no capture device: %v to %v are not two IP addresses", local, remote)
	}
	return nspcap.DeviceForPath(from, to)
}

func (p *pcapMSSClampProber) probe(probe *mssProbe, timeout time.Duration) (*mssProbeReply, error) {
	segment := buildTCPSYNSegment(p.srcIP, p.dstIP, probe.srcPort, probe.dstPort, uint16(probe.originalMSS))
	if err := p.sender.send(segment, probe.ttl); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, _, err := p.handle.ReadPacketData()
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("capture read failed: %w", err)
		}

		packet := gopacket.NewPacket(data, p.handle.LinkType(), gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		reply, err := classifyCapturedPacket(packet, probe)
		if err != nil {
			continue
		}
		if reply != nil {
			return reply, nil
		}
	}
	return probe.timeoutReply(), nil
}

func (p *pcapMSSClampProber) Close() error {
	p.handle.Close()
	return p.sender.Close()
}

// classifyCapturedPacket turns a captured packet into the reply to probe, or
// nil when the packet is about other traffic.
func classifyCapturedPacket(packet gopacket.Packet, probe *mssProbe) (*mssProbeReply, error) {
	var from net.IP
	switch l := packet.Layer(layers.LayerTypeIPv4); {
	case l != nil:
		from = l.(*layers.IPv4).SrcIP

	default:
		switch l := packet.Layer(layers.LayerTypeIPv6); {
		case l != nil:
			from = l.(*layers.IPv6).SrcIP

		default:
			return nil, nil
		}
	}

	if l := packet.Layer(layers.LayerTypeICMPv4); l != nil {
		icmp4 := l.(*layers.ICMPv4)

		switch icmp4.TypeCode.Type() {
		case layers.ICMPv4TypeTimeExceeded:
			return probe.replyFromICMP(from, icmpErrorTimeExceeded, icmp4.Payload)
		case layers.ICMPv4TypeDestinationUnreachable:
			return probe.replyFromICMP(from, icmpErrorDestUnreachable, icmp4.Payload)
		}
		return nil, nil
	}

	if l := packet.Layer(layers.LayerTypeICMPv6); l != nil {
		icmp6 := l.(*layers.ICMPv6)

		if len(icmp6.Payload) < 4 {
			return nil, nil
		}
		quoted := icmp6.Payload[4:]
		switch icmp6.TypeCode.Type() {
		case layers.ICMPv6TypeTimeExceeded:
			return probe.replyFromICMP(from, icmpErrorTimeExceeded, quoted)
		case layers.ICMPv6TypeDestinationUnreachable:
			return probe.replyFromICMP(from, icmpErrorDestUnreachable, quoted)
		}
		return nil, nil
	}

	if l := packet.Layer(layers.LayerTypeTCP); l != nil {
		tcp := l.(*layers.TCP)
		return probe.replyFromTCP(from, uint16(tcp.SrcPort), uint16(tcp.DstPort), tcp.SYN, tcp.ACK, tcp.RST), nil
	}

	return nil, nil
}
