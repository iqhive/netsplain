package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/iqhive/netsplain/pkg/common"
)

const (
	defaultMSSClampMSS    = 1460
	defaultMSSClampMaxTTL = 30
	mssProbeTimeout       = 2 * time.Second
	mssProbeTimeoutError  = "timeout waiting for ICMP response"
)

// IP protocol numbers for icmp.ParseMessage. These are the protocol numbers
// (1 and 58), not the ICMP "Time Exceeded" type numbers (11 and 3), which
// ParseMessage rejects.
var (
	icmpv4Protocol = ipv4.ICMPTypeTimeExceeded.Protocol()
	icmpv6Protocol = ipv6.ICMPTypeTimeExceeded.Protocol()
)

// normalizeMSSClampParams applies the defaults for zero values and rejects
// values that do not fit the IP TTL (uint8) and TCP MSS option (uint16)
// fields they end up in.
func normalizeMSSClampParams(params common.MSSClampTestParams) (common.MSSClampTestParams, error) {
	if params.OriginalMSS == 0 {
		params.OriginalMSS = defaultMSSClampMSS
	}
	if params.MaxTTL == 0 {
		params.MaxTTL = defaultMSSClampMaxTTL
	}
	if params.OriginalMSS < 1 || params.OriginalMSS > 65535 {
		return params, fmt.Errorf("invalid original MSS %d: must be between 1 and 65535", params.OriginalMSS)
	}
	if params.MaxTTL < 1 || params.MaxTTL > 255 {
		return params, fmt.Errorf("invalid max TTL %d: must be between 1 and 255", params.MaxTTL)
	}
	return params, nil
}

// mssProbe describes one TTL-limited TCP SYN probe.
type mssProbe struct {
	dstIP       net.IP
	srcPort     uint16
	dstPort     uint16
	ttl         int
	originalMSS int
}

// mssProbeReply is what the network answered to a probe. final is set when
// the reply shows the probe cannot get any further (it reached the
// destination, or a hop rejected it), so probing higher TTLs is pointless.
type mssProbeReply struct {
	hop   common.MSSClampHopResult
	final bool
}

// mssClampProber sends TTL-limited SYN probes and collects their replies.
type mssClampProber interface {
	// probe sends p and waits up to timeout for its reply. Not hearing back
	// is not an error: it is reported as a hop result with Error set.
	probe(p *mssProbe, timeout time.Duration) (*mssProbeReply, error)
	Close() error
}

// newMSSClampProber builds the platform prober (pcap capture on Linux, raw
// ICMP socket elsewhere). It is a variable so tests can substitute a fake.
var newMSSClampProber = newPlatformMSSClampProber

func (c *Client) runMSSClampTestImpl(params common.MSSClampTestParams) (*common.TestResult, error) {
	params, err := normalizeMSSClampParams(params)
	if err != nil {
		return nil, err
	}
	if c.serverTCPPort < 1 || c.serverTCPPort > 65535 {
		return nil, fmt.Errorf("invalid server TCP port %d", c.serverTCPPort)
	}
	dstPort := uint16(c.serverTCPPort)

	dstIP, err := resolveMSSClampTarget(c.serverAddr, c.useIPv6)
	if err != nil {
		return nil, err
	}
	srcIP, err := localIPForDestination(dstIP, dstPort)
	if err != nil {
		return nil, err
	}

	prober, err := newMSSClampProber(srcIP, dstIP, dstPort)
	if err != nil {
		return nil, err
	}
	defer prober.Close()

	baseSrcPort := mssProbeBaseSrcPort()

	startTime := time.Now()
	results := make([]common.MSSClampHopResult, 0, params.MaxTTL)

	for ttl := 1; ttl <= params.MaxTTL; ttl++ {
		if ctx := c.baseContext(); ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		probe := &mssProbe{
			dstIP:       dstIP,
			srcPort:     baseSrcPort + uint16(ttl),
			dstPort:     dstPort,
			ttl:         ttl,
			originalMSS: params.OriginalMSS,
		}

		reply, err := prober.probe(probe, mssProbeTimeout)
		if err != nil {
			if c.verbose {
				fmt.Printf("Error testing TTL %d: %v\n", ttl, err)
			}
			results = append(results, common.MSSClampHopResult{
				TTL:         ttl,
				OriginalMSS: params.OriginalMSS,
				Error:       err.Error(),
			})
			continue
		}

		results = append(results, reply.hop)
		if reply.final {
			break
		}
	}

	endTime := time.Now()
	clampDetected, clampHop := analyzeMSSClampResults(results)

	return &common.TestResult{
		Type:             common.MSSClampTest,
		StartTime:        startTime,
		EndTime:          endTime,
		Duration:         endTime.Sub(startTime).Seconds(),
		MSSClampDetected: clampDetected,
		MSSClampHop:      clampHop,
		MSSClampResults:  results,
	}, nil
}

// mssProbeBaseSrcPort picks a random base in the ephemeral range, leaving
// room for one port per TTL (at most 255) above it.
func mssProbeBaseSrcPort() uint16 {
	return uint16(33000 + rand.IntN(32000))
}

// analyzeMSSClampResults reports whether any hop quoted an MSS that differs
// from the one sent, and the TTL of the first such hop.
func analyzeMSSClampResults(results []common.MSSClampHopResult) (bool, int) {
	for _, result := range results {
		if result.Clamped {
			return true, result.TTL
		}
	}
	return false, 0
}

// resolveMSSClampTarget resolves host to the single IP the probes are sent
// to, preferring IPv6 when asked and falling back to whichever family exists.
func resolveMSSClampTarget(host string, preferIPv6 bool) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve destination address %q: %w", host, err)
	}
	var v4, v6 net.IP
	for _, ip := range ips {
		switch {
		case ip.To4() != nil:
			if v4 == nil {
				v4 = ip
			}

		case v6 == nil:
			v6 = ip
		}
	}
	switch {
	case preferIPv6 && v6 != nil:
		return v6, nil
	case v4 != nil:
		return v4, nil
	case v6 != nil:
		return v6, nil
	}
	return nil, fmt.Errorf("no IP addresses found for %q", host)
}

// localIPForDestination returns the local address the kernel routes dstIP
// through, by asking it to connect a UDP socket (nothing is sent).
func localIPForDestination(dstIP net.IP, port uint16) (net.IP, error) {
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: dstIP, Port: int(port)})
	if err != nil {
		return nil, fmt.Errorf("failed to determine local IP for %s: %w", dstIP, err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP, nil
}

// buildTCPSYNSegment builds a TCP SYN carrying a single MSS option. The
// checksum covers the IPv4/IPv6 pseudo-header for srcIP -> dstIP, which is
// why the raw socket that sends it must use srcIP as its source address.
func buildTCPSYNSegment(srcIP, dstIP net.IP, srcPort, dstPort, mss uint16) []byte {
	seg := make([]byte, 24)
	binary.BigEndian.PutUint16(seg[0:2], srcPort)
	binary.BigEndian.PutUint16(seg[2:4], dstPort)
	binary.BigEndian.PutUint32(seg[4:8], rand.Uint32())

	seg[12] = 6 << 4
	seg[13] = 0x02
	binary.BigEndian.PutUint16(seg[14:16], 65535)

	seg[20] = 2
	seg[21] = 4
	binary.BigEndian.PutUint16(seg[22:24], mss)
	binary.BigEndian.PutUint16(seg[16:18], tcpChecksum(seg, srcIP, dstIP))
	return seg
}

// tcpChecksum computes the TCP checksum of segment over the pseudo-header
// for srcIP -> dstIP. The segment's checksum field must be zero.
func tcpChecksum(segment []byte, srcIP, dstIP net.IP) uint16 {
	var pseudo []byte
	switch src4, dst4 := srcIP.To4(), dstIP.To4(); {
	case src4 != nil && dst4 != nil:
		pseudo = make([]byte, 12)
		copy(pseudo[0:4], src4)
		copy(pseudo[4:8], dst4)
		pseudo[9] = 6
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(segment)))

	default:
		pseudo = make([]byte, 40)
		copy(pseudo[0:16], srcIP.To16())
		copy(pseudo[16:32], dstIP.To16())
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(segment)))
		pseudo[39] = 6
	}

	data := append(pseudo, segment...)
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// rawTCPSender writes TCP segments through a raw IP socket: the kernel builds
// the IP header, and we control its TTL / hop limit per probe.
type rawTCPSender struct {
	conn net.PacketConn
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
	dst  *net.IPAddr
}

func newRawTCPSender(srcIP, dstIP net.IP) (*rawTCPSender, error) {
	network, wildcard := "ip4:tcp", "0.0.0.0"
	if dstIP.To4() == nil {
		network, wildcard = "ip6:tcp", "::"
	}

	conn, err := net.ListenPacket(network, srcIP.String())
	if err != nil {
		conn, err = net.ListenPacket(network, wildcard)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create raw TCP socket (MSS clamp detection needs root or CAP_NET_RAW): %w", err)
	}

	s := &rawTCPSender{conn: conn, dst: &net.IPAddr{IP: dstIP}}
	switch {
	case dstIP.To4() != nil:
		s.v4 = ipv4.NewPacketConn(conn)

	default:
		s.v6 = ipv6.NewPacketConn(conn)
	}
	return s, nil
}

// send writes segment to the destination with the given TTL / hop limit.
func (s *rawTCPSender) send(segment []byte, ttl int) error {
	var err error
	switch {
	case s.v4 != nil:
		err = s.v4.SetTTL(ttl)

	default:
		err = s.v6.SetHopLimit(ttl)
	}
	if err != nil {
		return fmt.Errorf("failed to set TTL %d: %w", ttl, err)
	}
	if _, err := s.conn.WriteTo(segment, s.dst); err != nil {
		return fmt.Errorf("failed to send probe: %w", err)
	}
	return nil
}

func (s *rawTCPSender) Close() error {
	return s.conn.Close()
}

// icmpErrorKind classifies the ICMP errors a probe can elicit.
type icmpErrorKind int

const (
	icmpErrorNone icmpErrorKind = iota
	icmpErrorTimeExceeded
	icmpErrorDestUnreachable
)

// parseICMPError parses an ICMPv4 (proto 1) or ICMPv6 (proto 58) message as
// read from a raw ICMP socket, i.e. without the outer IP header, and returns
// the error kind with the quoted original datagram. Other message types
// (echo replies, neighbour discovery, ...) yield icmpErrorNone.
func parseICMPError(proto int, data []byte) (icmpErrorKind, []byte, error) {
	msg, err := icmp.ParseMessage(proto, data)
	if err != nil {
		return icmpErrorNone, nil, fmt.Errorf("failed to parse ICMP message: %w", err)
	}
	switch body := msg.Body.(type) {
	case *icmp.TimeExceeded:
		return icmpErrorTimeExceeded, body.Data, nil
	case *icmp.DstUnreach:
		return icmpErrorDestUnreachable, body.Data, nil
	}
	return icmpErrorNone, nil, nil
}

// embeddedTCPProbe is what an ICMP error quotes of the original TCP probe.
type embeddedTCPProbe struct {
	dstIP   net.IP
	srcPort uint16
	dstPort uint16
	mss     int // 0 when the MSS option is absent or was not quoted
}

// parseEmbeddedTCPProbe parses the datagram quoted in an ICMP error: an IPv4
// or IPv6 header followed by at least the first 8 bytes of the TCP header.
// Routers may quote only those 8 bytes (RFC 792), in which case the ports
// are known but the MSS option is not.
func parseEmbeddedTCPProbe(quoted []byte) (embeddedTCPProbe, error) {
	var emb embeddedTCPProbe
	if len(quoted) == 0 {
		return emb, errors.New("empty quoted datagram")
	}

	var tcpStart int
	switch quoted[0] >> 4 {
	case 4:
		ihl := int(quoted[0]&0x0F) * 4
		if ihl < 20 {
			return emb, fmt.Errorf("malformed quoted IPv4 header: IHL %d bytes", ihl)
		}
		if len(quoted) < ihl {
			return emb, errors.New("quoted IPv4 header truncated")
		}
		if quoted[9] != 6 {
			return emb, fmt.Errorf("quoted datagram is not TCP (protocol %d)", quoted[9])
		}
		emb.dstIP = append(net.IP(nil), quoted[16:20]...)
		tcpStart = ihl
	case 6:
		if len(quoted) < 40 {
			return emb, errors.New("quoted IPv6 header truncated")
		}
		if quoted[6] != 6 {
			return emb, fmt.Errorf("quoted datagram is not TCP (next header %d)", quoted[6])
		}
		emb.dstIP = append(net.IP(nil), quoted[24:40]...)
		tcpStart = 40
	default:
		return emb, fmt.Errorf("quoted datagram has unknown IP version %d", quoted[0]>>4)
	}

	tcp := quoted[tcpStart:]
	if len(tcp) < 8 {
		return emb, errors.New("quoted TCP header too short")
	}
	emb.srcPort = binary.BigEndian.Uint16(tcp[0:2])
	emb.dstPort = binary.BigEndian.Uint16(tcp[2:4])
	if len(tcp) < 20 {
		return emb, nil
	}

	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 {
		return emb, fmt.Errorf("malformed quoted TCP header: data offset %d bytes", dataOffset)
	}

	emb.mss = extractMSSFromTCPOptions(tcp[20:min(dataOffset, len(tcp))])
	return emb, nil
}

// extractMSSFromTCPOptions returns the value of the MSS option, or 0 when
// there is none (or it is truncated).
func extractMSSFromTCPOptions(options []byte) int {
	for i := 0; i < len(options); {
		kind := options[i]
		switch kind {
		case 0:
			return 0
		case 1:
			i++
			continue
		}
		if i+1 >= len(options) {
			return 0
		}
		length := int(options[i+1])
		if length < 2 || i+length > len(options) {
			return 0
		}
		if kind == 2 && length == 4 {
			return int(binary.BigEndian.Uint16(options[i+2 : i+4]))
		}
		i += length
	}
	return 0
}

// matches reports whether a quoted probe is p (and not other traffic).
func (p *mssProbe) matches(emb embeddedTCPProbe) bool {
	return emb.srcPort == p.srcPort && emb.dstPort == p.dstPort && emb.dstIP.Equal(p.dstIP)
}

// replyFromICMP interprets an ICMP error received from `from` as the answer
// to p. It returns (nil, nil) for errors about other traffic and an error
// for a malformed quote.
func (p *mssProbe) replyFromICMP(from net.IP, kind icmpErrorKind, quoted []byte) (*mssProbeReply, error) {
	if kind == icmpErrorNone {
		return nil, nil
	}
	emb, err := parseEmbeddedTCPProbe(quoted)
	if err != nil {
		return nil, err
	}
	if !p.matches(emb) {
		return nil, nil
	}
	return &mssProbeReply{
		hop: common.MSSClampHopResult{
			TTL:         p.ttl,
			HopAddress:  from.String(),
			OriginalMSS: p.originalMSS,
			ReceivedMSS: emb.mss,
			Clamped:     emb.mss != 0 && emb.mss != p.originalMSS,
		},

		final: kind == icmpErrorDestUnreachable || from.Equal(p.dstIP),
	}, nil
}

// replyFromTCP interprets a TCP segment received from `from` as the
// destination's answer to p: a SYN-ACK (port open) or RST (port closed)
// both prove the probe arrived. Anything else returns nil.
func (p *mssProbe) replyFromTCP(from net.IP, srcPort, dstPort uint16, syn, ack, rst bool) *mssProbeReply {
	if !from.Equal(p.dstIP) || srcPort != p.dstPort || dstPort != p.srcPort {
		return nil
	}
	if !rst && !(syn && ack) {
		return nil
	}
	return &mssProbeReply{
		hop: common.MSSClampHopResult{
			TTL:         p.ttl,
			HopAddress:  from.String(),
			OriginalMSS: p.originalMSS,
		},
		final: true,
	}
}

// timeoutReply is the hop result for a probe nobody answered.
func (p *mssProbe) timeoutReply() *mssProbeReply {
	return &mssProbeReply{
		hop: common.MSSClampHopResult{
			TTL:         p.ttl,
			OriginalMSS: p.originalMSS,
			Error:       mssProbeTimeoutError,
		},
	}
}
