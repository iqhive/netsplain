//go:build linux

package client

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

// extendedErr encodes a struct sock_extended_err followed by the
// offender's sockaddr, as the kernel queues it.
func extendedErr(origin, icmpType, icmpCode uint8, offender net.IP) []byte {
	b := make([]byte, sockExtendedErrLen)
	binary.NativeEndian.PutUint32(b[0:4], uint32(unix.EHOSTUNREACH))
	b[4], b[5], b[6] = origin, icmpType, icmpCode
	if ip4 := offender.To4(); ip4 != nil {
		sa := make([]byte, 16)
		binary.NativeEndian.PutUint16(sa[0:2], unix.AF_INET)
		copy(sa[4:8], ip4)
		return append(b, sa...)
	}
	sa := make([]byte, 28)
	binary.NativeEndian.PutUint16(sa[0:2], unix.AF_INET6)
	copy(sa[8:24], offender.To16())
	return append(b, sa...)
}

func ttlCmsg(level, typ int32, ttl int32) unix.SocketControlMessage {
	d := make([]byte, 4)
	binary.NativeEndian.PutUint32(d, uint32(ttl))
	return unix.SocketControlMessage{Header: unix.Cmsghdr{Level: level, Type: typ}, Data: d}
}

// tfoSYNQuote constructs a SYN with common TCP options and a synthetic sequence.
func tfoSYNQuote(payload int) []byte {
	h := make([]byte, 52, 52+payload)
	binary.BigEndian.PutUint16(h[0:2], 40000)
	binary.BigEndian.PutUint16(h[2:4], 5201)
	binary.BigEndian.PutUint32(h[4:8], 0x01020304)
	h[12] = 13 << 4
	h[13] = 0x02
	binary.BigEndian.PutUint16(h[14:16], 32768)
	opts := []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 10, 34, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1}
	copy(h[20:], opts)
	return append(h, make([]byte, payload)...)
}

func TestParseErrQueueCmsgs(t *testing.T) {
	rep := parseErrQueueCmsgs([]unix.SocketControlMessage{
		{Header: unix.Cmsghdr{Level: unix.SOL_IP, Type: unix.IP_RECVERR}, Data: extendedErr(unix.SO_EE_ORIGIN_ICMP, 11, 0, net.ParseIP("192.0.2.1"))},
		ttlCmsg(unix.SOL_IP, unix.IP_TTL, 64),
	})
	if !rep.ok || rep.origin != unix.SO_EE_ORIGIN_ICMP || rep.icmpType != 11 || rep.errno != uint32(unix.EHOSTUNREACH) {
		t.Fatalf("v4 report %+v", rep)
	}
	if !rep.offender.Equal(net.ParseIP("192.0.2.1")) || rep.replyTTL != 64 {
		t.Fatalf("v4 offender %v ttl %d", rep.offender, rep.replyTTL)
	}

	rep = parseErrQueueCmsgs([]unix.SocketControlMessage{
		ttlCmsg(unix.SOL_IPV6, unix.IPV6_HOPLIMIT, 61),
		{Header: unix.Cmsghdr{Level: unix.SOL_IPV6, Type: unix.IPV6_RECVERR}, Data: extendedErr(unix.SO_EE_ORIGIN_ICMP6, 3, 0, net.ParseIP("2001:db8::1"))},
	})
	if !rep.ok || rep.origin != unix.SO_EE_ORIGIN_ICMP6 || !rep.offender.Equal(net.ParseIP("2001:db8::1")) || rep.replyTTL != 61 {
		t.Fatalf("v6 report %+v", rep)
	}

	if rep := parseErrQueueCmsgs([]unix.SocketControlMessage{{Header: unix.Cmsghdr{Level: unix.SOL_IP, Type: unix.IP_RECVERR}, Data: []byte{1, 2}}}); rep.ok {
		t.Fatal("a short extended error must be ignored")
	}
}

func TestWalkProbeQuotes(t *testing.T) {
	icmp := errQueueReport{ok: true, origin: unix.SO_EE_ORIGIN_ICMP, icmpType: 11, offender: net.ParseIP("192.0.2.1"), replyTTL: 64}
	dst := net.ParseIP("203.0.113.50")

	full := walkProbe{HopProbe: common.HopProbe{Variant: walkTFOSYN}, sentData: 17}
	full.applyErrQueue(icmp, tfoSYNQuote(17), dst)
	if full.Outcome != "icmp" || full.Addr != "192.0.2.1" || full.QuoteLen != 69 || full.Error != "" {
		t.Fatalf("full quote probe %+v", full.HopProbe)
	}
	if full.FastOpenOption == nil || !*full.FastOpenOption || full.Quoted.PayloadLen != 17 || full.Quoted.Options.FastOpenCookieLen != 8 {
		t.Fatalf("full quote parse %+v %+v", full.FastOpenOption, full.Quoted)
	}
	if full.Quoted.Options.Summary != "MSS1460,SACKOK,TS,NOP,WS10,TFO:8,NOP,NOP" {
		t.Errorf("options %q", full.Quoted.Options.Summary)
	}

	short := walkProbe{HopProbe: common.HopProbe{Variant: walkTFOSYN}, sentData: 17}
	short.applyErrQueue(icmp, tfoSYNQuote(0)[:8], dst)
	if short.QuoteLen != 8 || short.FastOpenOption != nil || short.Quoted == nil || short.Quoted.SrcPort != 40000 || short.Quoted.PayloadLen != -1 {
		t.Fatalf("8-byte quote %+v %+v", short.HopProbe, short.Quoted)
	}

	unreach := walkProbe{HopProbe: common.HopProbe{Variant: walkPlainSYN}}
	unreach.applyErrQueue(errQueueReport{ok: true, origin: unix.SO_EE_ORIGIN_ICMP, icmpType: 3, icmpCode: 13, offender: dst, errno: uint32(unix.EHOSTUNREACH)}, nil, dst)
	if unreach.Outcome != "icmp" || !unreach.fromDst || !strings.Contains(unreach.Error, "icmp type 3 code 13") {
		t.Fatalf("destination unreachable %+v", unreach)
	}

	stripped := walkProbe{HopProbe: common.HopProbe{Variant: walkTFOSYN}, sentData: 17}
	q := tfoSYNQuote(5)
	q[20+20] = 1
	for i := 41; i < 52; i++ {
		q[i] = 1
	}
	stripped.applyErrQueue(icmp, q, dst)
	plain := walkProbe{HopProbe: common.HopProbe{Variant: walkPlainSYN, Outcome: "icmp", Addr: "192.0.2.1", RTTMs: 0.2}}
	nocookie := walkProbe{HopProbe: common.HopProbe{Variant: walkTFONoCookieSYN, Outcome: "silent"}}
	hop := assembleHop(1, dst, []walkProbe{plain, stripped, nocookie})
	if hop.Addr != "192.0.2.1" || hop.Destination || hop.RTTMs != 0.2 {
		t.Fatalf("hop %+v", hop)
	}
	for _, want := range []string{"TFO option missing", "SYN data truncated (tfo-syn quoted 5 of 17 bytes)", "tfo-nocookie-syn unanswered"} {
		if !strings.Contains(hop.Note, want) {
			t.Errorf("hop note %q misses %q", hop.Note, want)
		}
	}
}

// TestWalkNATHopIsNotDestination: a port-forwarding router that owns the
// server's public address sends Time Exceeded from that address. The
// destination host never does, so the hop is a router: the walk must not
// stop there and call it the server.
func TestWalkNATHopIsNotDestination(t *testing.T) {
	dst := net.ParseIP("203.0.113.10")
	te := errQueueReport{ok: true, origin: unix.SO_EE_ORIGIN_ICMP, icmpType: 11, offender: dst, replyTTL: 60}
	var probes []walkProbe
	for _, v := range synWalkVariants {
		p := walkProbe{HopProbe: common.HopProbe{Variant: v}}
		p.applyErrQueue(te, tfoSYNQuote(0), dst)
		if p.fromDst || !p.dstTimeExceeded {
			t.Fatalf("%s: fromDst %v dstTimeExceeded %v", v, p.fromDst, p.dstTimeExceeded)
		}
		probes = append(probes, p)
	}
	hop := assembleHop(5, dst, probes)
	if hop.Destination || hop.Addr != dst.String() || !strings.Contains(hop.Note, "NAT/port-forward") {
		t.Fatalf("NAT hop %+v", hop)
	}

	syn := walkProbe{HopProbe: common.HopProbe{Variant: walkPlainSYN, Outcome: "synack", Addr: dst.String(), RTTMs: 4}, fromDst: true}
	if next := assembleHop(6, dst, []walkProbe{syn}); !next.Destination {
		t.Fatalf("server hop %+v", next)
	}
}

// TestWalkRejectedTFOSYN: a filter refusing the TFO SYN with ICMP
// "administratively prohibited" answers from its own address. The hop
// names the rejection; it is not a second (per-flow) path.
func TestWalkRejectedTFOSYN(t *testing.T) {
	dst := net.ParseIP("198.51.100.200")
	te := errQueueReport{ok: true, origin: unix.SO_EE_ORIGIN_ICMP, icmpType: 11, offender: net.ParseIP("198.51.100.33"), replyTTL: 60}
	reject := errQueueReport{ok: true, origin: unix.SO_EE_ORIGIN_ICMP, icmpType: 3, icmpCode: 13, offender: net.ParseIP("198.51.100.7"), errno: uint32(unix.EHOSTUNREACH), replyTTL: 61}
	plain := walkProbe{HopProbe: common.HopProbe{Variant: walkPlainSYN}}
	plain.applyErrQueue(te, tfoSYNQuote(0)[:40], dst)
	tfo := walkProbe{HopProbe: common.HopProbe{Variant: walkTFOSYN}, sentData: 17}
	tfo.applyErrQueue(reject, tfoSYNQuote(17), dst)
	hop := assembleHop(4, dst, []walkProbe{plain, tfo})
	if hop.Addr != "198.51.100.33" || strings.Contains(hop.Note, "per-flow") || !strings.Contains(hop.Note, "tfo-syn rejected by 198.51.100.7 (icmp type 3 code 13") {
		t.Fatalf("hop %+v", hop)
	}
}

// TestWalkPaddedQuote: a router that pads its quote under RFC 4884 (and
// appends MPLS extensions) hands the error queue more bytes after the
// quoted TCP header than the SYN carried. They are not SYN data: the hops
// that quoted the 17 bytes as sent must not look truncated.
func TestWalkPaddedQuote(t *testing.T) {
	dst := net.ParseIP("203.0.113.50")
	var hops []common.PathHop
	for ttl, payload := range map[int]int{1: 17, 2: 17 + 51 + 8 + 20, 3: 17} {
		icmp := errQueueReport{ok: true, origin: unix.SO_EE_ORIGIN_ICMP, icmpType: 11, offender: net.IPv4(10, 0, 0, byte(ttl)), replyTTL: 64}
		p := walkProbe{HopProbe: common.HopProbe{Variant: walkTFOSYN}, sentData: 17}
		p.applyErrQueue(icmp, tfoSYNQuote(payload), dst)
		if p.Quoted == nil || p.Quoted.PayloadLen != 17 {
			t.Fatalf("TTL %d: quoted payload %+v, want the 17 bytes sent", ttl, p.Quoted)
		}
		hops = append(hops, assembleHop(ttl, dst, []walkProbe{p}))
	}
	w := summarizeWalk(hops)
	if w.truncatedHop != 0 || w.payloadLen != 17 || len(w.kept) != 3 {
		t.Fatalf("walk summary %+v: a padded quote made a normal hop look truncated", w)
	}
	for _, h := range hops {
		if strings.Contains(h.Note, "truncated") {
			t.Errorf("TTL %d note %q", h.TTL, h.Note)
		}
	}
}

// TestSYNWalkLoopback walks to a local listener: TTL 1 already reaches
// the destination, which answers every variant with a SYN-ACK.
func TestSYNWalkLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	port := ln.Addr().(*net.TCPAddr).Port
	hops, traffic, err := runSYNWalk(ctx, net.ParseIP("127.0.0.1"), port, []byte("{\"type\":\"probe\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 1 || hops[0].TTL != 1 || !hops[0].Destination || hops[0].Addr != "127.0.0.1" {
		t.Fatalf("hops %+v", hops)
	}
	if len(hops[0].Probes) != len(synWalkVariants) || traffic <= 0 {
		t.Fatalf("probes %+v traffic %d", hops[0].Probes, traffic)
	}
	for _, p := range hops[0].Probes {
		if p.Outcome != "synack" {
			t.Errorf("%s: outcome %q (%s), want synack", p.Variant, p.Outcome, p.Error)
		}
	}
}

// TestTCPMetricsLookup reads the kernel's TCP metrics cache without
// privilege; an address never contacted has no entry.
func TestTCPMetricsLookup(t *testing.T) {
	m, err := readTCPMetrics(net.ParseIP("192.0.2.123"), nil)
	if err != nil {
		t.Fatalf("tcp_metrics lookup: %v", err)
	}
	if m.Found {
		t.Logf("unexpected cache entry for TEST-NET-1: %+v", m)
	}

	requireLoopbackFastOpen(t)
	s := startInvestigationServer(t)
	for i := 0; i < 2; i++ {
		runTFOTrial(context.Background(), trialSpec{Arm: common.TFOArmEarly, Addr: "127.0.0.1", Port: s.GetTCPPort(), TFO: true})
	}
	m, err = readTCPMetrics(net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1"))
	if err != nil || !m.Found || m.CookieLen == 0 {
		t.Fatalf("loopback metrics %+v err %v, want a cached cookie", m, err)
	}
}
