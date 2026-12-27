package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/iqhive/netsplain/pkg/common"
)

var (
	testHopIP  = net.IPv4(192, 0, 2, 1)
	testDstIP  = net.IPv4(198, 51, 100, 9)
	testSrcIP  = net.IPv4(192, 0, 2, 200)
	testHopIP6 = net.ParseIP("2001:db8::1")
	testDstIP6 = net.ParseIP("2001:db8::9")
	testSrcIP6 = net.ParseIP("2001:db8::c8")
)

// mssOption is a TCP MSS option (kind 2, length 4) carrying mss.
func mssOption(mss uint16) []byte {
	return []byte{2, 4, byte(mss >> 8), byte(mss)}
}

// buildQuotedTCP builds the TCP header a router quotes in an ICMP error:
// ports, then a header whose data-offset nibble and options are controlled
// by the caller (the nibble is attacker-controlled on the wire).
func buildQuotedTCP(srcPort, dstPort uint16, dataOffsetNibble byte, options []byte) []byte {
	tcp := make([]byte, 20+len(options))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = dataOffsetNibble << 4
	tcp[13] = 0x02
	copy(tcp[20:], options)
	return tcp
}

// buildQuotedIPv4TCP builds an IPv4 datagram (IHL 5, protocol TCP) around
// the given TCP header, as quoted by an ICMPv4 error.
func buildQuotedIPv4TCP(srcIP, dstIP net.IP, tcp []byte) []byte {
	quoted := make([]byte, 20+len(tcp))
	quoted[0] = 0x45
	binary.BigEndian.PutUint16(quoted[2:4], uint16(len(quoted)))
	quoted[8] = 64
	quoted[9] = 6
	copy(quoted[12:16], srcIP.To4())
	copy(quoted[16:20], dstIP.To4())
	copy(quoted[20:], tcp)
	return quoted
}

// buildQuotedIPv6TCP builds an IPv6 datagram (next header TCP) around the
// given TCP header, as quoted by an ICMPv6 error.
func buildQuotedIPv6TCP(srcIP, dstIP net.IP, tcp []byte) []byte {
	quoted := make([]byte, 40+len(tcp))
	quoted[0] = 0x60
	binary.BigEndian.PutUint16(quoted[4:6], uint16(len(tcp)))
	quoted[6] = 6
	quoted[7] = 64
	copy(quoted[8:24], srcIP.To16())
	copy(quoted[24:40], dstIP.To16())
	copy(quoted[40:], tcp)
	return quoted
}

func TestMSSClampNormalizeParams(t *testing.T) {
	tests := []struct {
		name    string
		in      common.MSSClampTestParams
		want    common.MSSClampTestParams
		wantErr string
	}{
		{"zero values take the defaults", common.MSSClampTestParams{}, common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 30}, ""},
		{"explicit values are kept", common.MSSClampTestParams{OriginalMSS: 1400, MaxTTL: 12}, common.MSSClampTestParams{OriginalMSS: 1400, MaxTTL: 12}, ""},
		{"largest valid values", common.MSSClampTestParams{OriginalMSS: 65535, MaxTTL: 255}, common.MSSClampTestParams{OriginalMSS: 65535, MaxTTL: 255}, ""},
		{"negative MSS", common.MSSClampTestParams{OriginalMSS: -1, MaxTTL: 30}, common.MSSClampTestParams{}, "invalid original MSS -1"},
		{"MSS overflows uint16", common.MSSClampTestParams{OriginalMSS: 65536, MaxTTL: 30}, common.MSSClampTestParams{}, "invalid original MSS 65536"},
		{"negative TTL", common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: -1}, common.MSSClampTestParams{}, "invalid max TTL -1"},
		{"TTL overflows uint8", common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 256}, common.MSSClampTestParams{}, "invalid max TTL 256"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeMSSClampParams(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestMSSClampResolveTargetLiterals(t *testing.T) {
	ip, err := resolveMSSClampTarget("127.0.0.1", true)
	if err != nil || !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("IPv4 literal: got %v, %v", ip, err)
	}
	ip, err = resolveMSSClampTarget("::1", false)
	if err != nil || !ip.Equal(net.IPv6loopback) {
		t.Errorf("IPv6 literal: got %v, %v", ip, err)
	}
}

func TestMSSClampParseEmbeddedTCPProbe(t *testing.T) {
	tests := []struct {
		name    string
		quoted  []byte
		want    embeddedTCPProbe
		wantErr string
	}{
		{
			name:   "IPv4 quote with MSS option",
			quoted: buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, 6, mssOption(1400))),
			want:   embeddedTCPProbe{dstIP: testDstIP.To4(), srcPort: 40001, dstPort: 5201, mss: 1400},
		},
		{
			name:   "IPv6 quote with MSS option",
			quoted: buildQuotedIPv6TCP(testSrcIP6, testDstIP6, buildQuotedTCP(40002, 443, 6, mssOption(1220))),
			want:   embeddedTCPProbe{dstIP: testDstIP6, srcPort: 40002, dstPort: 443, mss: 1220},
		},
		{
			name:   "MSS after a NOP is still found",
			quoted: buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40003, 5201, 7, append([]byte{1, 1, 1, 1}, mssOption(1452)...))),
			want:   embeddedTCPProbe{dstIP: testDstIP.To4(), srcPort: 40003, dstPort: 5201, mss: 1452},
		},
		{
			name:   "RFC 792 minimal quote: ports only",
			quoted: buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40004, 5201, 6, mssOption(1400))[:8]),
			want:   embeddedTCPProbe{dstIP: testDstIP.To4(), srcPort: 40004, dstPort: 5201, mss: 0},
		},
		{
			name:   "options cut short by the quoting router",
			quoted: buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40005, 5201, 6, mssOption(1400))[:22]),
			want:   embeddedTCPProbe{dstIP: testDstIP.To4(), srcPort: 40005, dstPort: 5201, mss: 0},
		},
		{
			name:   "no options at all",
			quoted: buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40006, 5201, 5, nil)),
			want:   embeddedTCPProbe{dstIP: testDstIP.To4(), srcPort: 40006, dstPort: 5201, mss: 0},
		},
		{name: "empty", quoted: nil, wantErr: "empty"},
		{name: "unknown IP version", quoted: []byte{0x75, 0, 0, 0}, wantErr: "unknown IP version"},
		{name: "IPv4 IHL below 20 bytes", quoted: append([]byte{0x41}, make([]byte, 40)...), wantErr: "IHL"},
		{name: "IPv4 header truncated", quoted: []byte{0x45, 0, 0, 0}, wantErr: "truncated"},
		{name: "IPv6 header truncated", quoted: []byte{0x60, 0, 0, 0}, wantErr: "truncated"},
		{
			name: "quoted datagram is UDP",
			quoted: func() []byte {
				q := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(1, 2, 5, nil))
				q[9] = 17
				return q
			}(),
			wantErr: "not TCP",
		},
		{name: "TCP header shorter than 8 bytes", quoted: buildQuotedIPv4TCP(testSrcIP, testDstIP, []byte{0, 1, 0, 2}), wantErr: "too short"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseEmbeddedTCPProbe(tt.quoted)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %v (result %+v)", tt.wantErr, err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.dstIP.Equal(tt.want.dstIP) || got.srcPort != tt.want.srcPort || got.dstPort != tt.want.dstPort || got.mss != tt.want.mss {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Reject all TCP data offsets below 20 bytes, regardless of the nibble
// value.
func TestMSSClampParseEmbeddedTCPProbeRejectsMalformedDataOffset(t *testing.T) {
	for _, nibble := range []byte{0, 1, 2, 3, 4} {
		quoted := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, nibble, mssOption(1400)))
		_, err := parseEmbeddedTCPProbe(quoted)
		if err == nil || !strings.Contains(err.Error(), "data offset") {
			t.Errorf("data offset nibble %d: expected data offset error, got %v", nibble, err)
		}
	}
}

func TestMSSClampExtractMSSFromTCPOptions(t *testing.T) {
	tests := []struct {
		name    string
		options []byte
		want    int
	}{
		{"empty", nil, 0},
		{"MSS only", mssOption(1460), 1460},
		{"NOPs then MSS", append([]byte{1, 1}, mssOption(1380)...), 1380},
		{"other option then MSS", append([]byte{3, 3, 7, 1}, mssOption(1300)...), 1300},
		{"end of list before MSS", append([]byte{0}, mssOption(1460)...), 0},
		{"MSS with wrong length", []byte{2, 3, 5, 0}, 0},
		{"option length runs past the end", []byte{3, 10, 0}, 0},
		{"option length below 2", []byte{3, 1, 0, 0}, 0},
		{"kind without length byte", []byte{1, 2}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := extractMSSFromTCPOptions(tt.options); got != tt.want {
				t.Errorf("got %d, want %d", got, tt.want)
			}
		})
	}
}

// marshalICMP builds the wire form of an ICMP message as a raw ICMP socket
// would deliver it (no outer IP header).
func marshalICMP(t *testing.T, typ icmp.Type, body icmp.MessageBody) []byte {
	t.Helper()
	data, err := (&icmp.Message{Type: typ, Code: 0, Body: body}).Marshal(nil)
	if err != nil {
		t.Fatalf("marshal ICMP message: %v", err)
	}
	return data
}

func TestMSSClampParseICMPError(t *testing.T) {
	quoted4 := buildQuotedIPv4TCP(testSrcIP, testDstIP, buildQuotedTCP(40001, 5201, 6, mssOption(1400)))
	quoted6 := buildQuotedIPv6TCP(testSrcIP6, testDstIP6, buildQuotedTCP(40001, 5201, 6, mssOption(1220)))

	tests := []struct {
		name     string
		proto    int
		data     []byte
		wantKind icmpErrorKind
		wantData []byte
		wantErr  bool
	}{
		{"ICMPv4 time exceeded", icmpv4Protocol, marshalICMP(t, ipv4.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: quoted4}), icmpErrorTimeExceeded, quoted4, false},
		{"ICMPv4 destination unreachable", icmpv4Protocol, marshalICMP(t, ipv4.ICMPTypeDestinationUnreachable, &icmp.DstUnreach{Data: quoted4}), icmpErrorDestUnreachable, quoted4, false},
		{"ICMPv6 time exceeded", icmpv6Protocol, marshalICMP(t, ipv6.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: quoted6}), icmpErrorTimeExceeded, quoted6, false},
		{"ICMPv6 destination unreachable", icmpv6Protocol, marshalICMP(t, ipv6.ICMPTypeDestinationUnreachable, &icmp.DstUnreach{Data: quoted6}), icmpErrorDestUnreachable, quoted6, false},
		{"ICMPv4 echo reply is not an error", icmpv4Protocol, marshalICMP(t, ipv4.ICMPTypeEchoReply, &icmp.Echo{ID: 1, Seq: 1}), icmpErrorNone, nil, false},
		{"truncated message", icmpv4Protocol, []byte{11, 0}, icmpErrorNone, nil, true},

		{"ICMP type used as protocol number", int(ipv4.ICMPTypeTimeExceeded), marshalICMP(t, ipv4.ICMPTypeTimeExceeded, &icmp.TimeExceeded{Data: quoted4}), icmpErrorNone, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind, data, err := parseICMPError(tt.proto, tt.data)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got kind %d data %x", kind, data)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if kind != tt.wantKind {
				t.Errorf("kind: got %d, want %d", kind, tt.wantKind)
			}
			if string(data) != string(tt.wantData) {
				t.Errorf("quoted data mismatch:\n got %x\nwant %x", data, tt.wantData)
			}
		})
	}
}

func TestMSSClampReplyFromICMP(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 3, originalMSS: 1460}
	quoted := func(srcPort, dstPort uint16, dstIP net.IP, mss uint16) []byte {
		return buildQuotedIPv4TCP(testSrcIP, dstIP, buildQuotedTCP(srcPort, dstPort, 6, mssOption(mss)))
	}

	t.Run("clamped MSS at an intermediate hop", func(t *testing.T) {
		reply, err := probe.replyFromICMP(testHopIP, icmpErrorTimeExceeded, quoted(40001, 5201, testDstIP, 1400))
		if err != nil || reply == nil {
			t.Fatalf("expected reply, got %v, %v", reply, err)
		}
		want := common.MSSClampHopResult{TTL: 3, HopAddress: "192.0.2.1", OriginalMSS: 1460, ReceivedMSS: 1400, Clamped: true}
		if reply.hop != want {
			t.Errorf("hop: got %+v, want %+v", reply.hop, want)
		}
		if reply.final {
			t.Error("a Time Exceeded from an intermediate hop must not be final")
		}
	})

	t.Run("unchanged MSS is not clamped", func(t *testing.T) {
		reply, err := probe.replyFromICMP(testHopIP, icmpErrorTimeExceeded, quoted(40001, 5201, testDstIP, 1460))
		if err != nil || reply == nil {
			t.Fatalf("expected reply, got %v, %v", reply, err)
		}
		if reply.hop.Clamped || reply.hop.ReceivedMSS != 1460 {
			t.Errorf("got %+v, want ReceivedMSS 1460 and Clamped=false", reply.hop)
		}
	})

	t.Run("error from the destination itself is final", func(t *testing.T) {
		reply, err := probe.replyFromICMP(testDstIP, icmpErrorTimeExceeded, quoted(40001, 5201, testDstIP, 1460))
		if err != nil || reply == nil || !reply.final {
			t.Fatalf("expected final reply, got %+v, %v", reply, err)
		}
	})

	t.Run("destination unreachable is final", func(t *testing.T) {
		reply, err := probe.replyFromICMP(testHopIP, icmpErrorDestUnreachable, quoted(40001, 5201, testDstIP, 1460))
		if err != nil || reply == nil || !reply.final {
			t.Fatalf("expected final reply, got %+v, %v", reply, err)
		}
	})

	t.Run("other traffic is ignored", func(t *testing.T) {
		for name, q := range map[string][]byte{
			"different source port":      quoted(40002, 5201, testDstIP, 1460),
			"different destination port": quoted(40001, 80, testDstIP, 1460),
			"different destination IP":   quoted(40001, 5201, testHopIP, 1460),
		} {
			reply, err := probe.replyFromICMP(testHopIP, icmpErrorTimeExceeded, q)
			if err != nil || reply != nil {
				t.Errorf("%s: expected (nil, nil), got %+v, %v", name, reply, err)
			}
		}
		reply, err := probe.replyFromICMP(testHopIP, icmpErrorNone, nil)
		if err != nil || reply != nil {
			t.Errorf("non-error ICMP: expected (nil, nil), got %+v, %v", reply, err)
		}
	})

	t.Run("malformed quote is an error", func(t *testing.T) {
		if _, err := probe.replyFromICMP(testHopIP, icmpErrorTimeExceeded, []byte{0x45}); err == nil {
			t.Error("expected error for truncated quote")
		}
	})
}

func TestMSSClampReplyFromTCP(t *testing.T) {
	probe := &mssProbe{dstIP: testDstIP, srcPort: 40001, dstPort: 5201, ttl: 4, originalMSS: 1460}

	for name, tt := range map[string]struct {
		from             net.IP
		srcPort, dstPort uint16
		syn, ack, rst    bool
		wantFinal        bool
	}{
		"SYN-ACK from destination":       {testDstIP, 5201, 40001, true, true, false, true},
		"RST from destination":           {testDstIP, 5201, 40001, false, true, true, true},
		"plain ACK is not an answer":     {testDstIP, 5201, 40001, false, true, false, false},
		"SYN-ACK from another host":      {testHopIP, 5201, 40001, true, true, false, false},
		"SYN-ACK for another connection": {testDstIP, 5201, 40009, true, true, false, false},
		"SYN-ACK from another port":      {testDstIP, 5202, 40001, true, true, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			reply := probe.replyFromTCP(tt.from, tt.srcPort, tt.dstPort, tt.syn, tt.ack, tt.rst)
			if !tt.wantFinal {
				if reply != nil {
					t.Fatalf("expected nil, got %+v", reply)
				}
				return
			}
			if reply == nil || !reply.final {
				t.Fatalf("expected final reply, got %+v", reply)
			}
			want := common.MSSClampHopResult{TTL: 4, HopAddress: testDstIP.String(), OriginalMSS: 1460}
			if reply.hop != want {
				t.Errorf("hop: got %+v, want %+v", reply.hop, want)
			}
		})
	}
}

// onesComplementSum folds data into a 16-bit ones' complement sum; a segment
// with a correct checksum sums (with its pseudo-header) to 0xFFFF.
func onesComplementSum(data []byte) uint16 {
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
	return uint16(sum)
}

func TestMSSClampBuildTCPSYNSegment(t *testing.T) {
	for name, tt := range map[string]struct {
		srcIP, dstIP net.IP
		pseudo       func(seg []byte) []byte
	}{
		"IPv4": {testSrcIP, testDstIP, func(seg []byte) []byte {
			p := make([]byte, 12)
			copy(p[0:4], testSrcIP.To4())
			copy(p[4:8], testDstIP.To4())
			p[9] = 6
			binary.BigEndian.PutUint16(p[10:12], uint16(len(seg)))
			return p
		}},
		"IPv6": {testSrcIP6, testDstIP6, func(seg []byte) []byte {
			p := make([]byte, 40)
			copy(p[0:16], testSrcIP6)
			copy(p[16:32], testDstIP6)
			binary.BigEndian.PutUint32(p[32:36], uint32(len(seg)))
			p[39] = 6
			return p
		}},
	} {
		t.Run(name, func(t *testing.T) {
			seg := buildTCPSYNSegment(tt.srcIP, tt.dstIP, 40001, 5201, 1400)
			if len(seg) != 24 {
				t.Fatalf("segment length %d, want 24", len(seg))
			}
			if seg[12]>>4 != 6 {
				t.Errorf("data offset %d words, want 6", seg[12]>>4)
			}
			if seg[13] != 0x02 {
				t.Errorf("flags %#x, want SYN only", seg[13])
			}
			if sum := onesComplementSum(append(tt.pseudo(seg), seg...)); sum != 0xFFFF {
				t.Errorf("checksum verification sum %#x, want 0xffff", sum)
			}

			// What a router quotes back must parse to the probe we sent.
			var quoted []byte
			switch {
			case tt.dstIP.To4() != nil:
				quoted = buildQuotedIPv4TCP(tt.srcIP, tt.dstIP, seg)

			default:
				quoted = buildQuotedIPv6TCP(tt.srcIP, tt.dstIP, seg)
			}
			emb, err := parseEmbeddedTCPProbe(quoted)
			if err != nil {
				t.Fatalf("parse quoted segment: %v", err)
			}
			if emb.srcPort != 40001 || emb.dstPort != 5201 || emb.mss != 1400 || !emb.dstIP.Equal(tt.dstIP) {
				t.Errorf("round trip: got %+v", emb)
			}
		})
	}
}

func TestMSSClampProbeBaseSrcPortLeavesRoomForAllTTLs(t *testing.T) {
	for i := 0; i < 1000; i++ {
		base := mssProbeBaseSrcPort()
		if base < 1024 || int(base)+255 > 65535 {
			t.Fatalf("base port %d cannot host 255 probes", base)
		}
	}
}

// fakeMSSClampProber scripts the replies of the probe loop and records the
// probes it was asked to send.
type fakeMSSClampProber struct {
	script func(p *mssProbe) (*mssProbeReply, error)
	probes []mssProbe
	closed bool
}

func (f *fakeMSSClampProber) probe(p *mssProbe, timeout time.Duration) (*mssProbeReply, error) {
	f.probes = append(f.probes, *p)
	return f.script(p)
}

func (f *fakeMSSClampProber) Close() error {
	f.closed = true
	return nil
}

// useFakeMSSClampProber makes runMSSClampTestImpl use a scripted prober for
// the rest of the test and returns it for inspection. srcIP and dstIP
// resolution still run for real (against loopback).
func useFakeMSSClampProber(t *testing.T, script func(p *mssProbe) (*mssProbeReply, error)) *fakeMSSClampProber {
	t.Helper()
	fake := &fakeMSSClampProber{script: script}
	orig := newMSSClampProber
	newMSSClampProber = func(srcIP, dstIP net.IP, dstPort uint16) (mssClampProber, error) {
		return fake, nil
	}
	t.Cleanup(func() { newMSSClampProber = orig })
	return fake
}

func newMSSClampTestClient(port int) *Client {
	return NewClient("127.0.0.1", port, 5202, 5201, 5202, 53, "8.8.8.8", false, false, false, false, true, nil)
}

func TestMSSClampLoopStopsAtDestination(t *testing.T) {
	fake := useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		if p.ttl == 3 {
			return p.replyFromTCP(p.dstIP, p.dstPort, p.srcPort, true, true, false), nil
		}
		return p.replyFromICMP(testHopIP, icmpErrorTimeExceeded,
			buildQuotedIPv4TCP(testSrcIP, p.dstIP, buildQuotedTCP(p.srcPort, p.dstPort, 6, mssOption(uint16(p.originalMSS)))))
	})

	result, err := newMSSClampTestClient(5201).RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 30})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.MSSClampResults) != 3 {
		t.Fatalf("expected probing to stop at the destination (3 hops), got %d results", len(result.MSSClampResults))
	}
	last := result.MSSClampResults[2]
	if last.HopAddress != "127.0.0.1" || last.TTL != 3 {
		t.Errorf("last hop should be the destination at TTL 3, got %+v", last)
	}
	if result.MSSClampDetected {
		t.Error("no clamping was scripted")
	}
	if !fake.closed {
		t.Error("prober was not closed")
	}
	for i, p := range fake.probes {
		if p.ttl != i+1 || p.dstPort != 5201 || p.originalMSS != 1460 || !p.dstIP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Errorf("probe %d: unexpected %+v", i, p)
		}
		if i > 0 && p.srcPort == fake.probes[i-1].srcPort {
			t.Errorf("probe %d reuses source port %d", i, p.srcPort)
		}
	}
}

func TestMSSClampLoopDetectsClampAtHop(t *testing.T) {
	useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		mss := uint16(p.originalMSS)
		if p.ttl >= 2 {
			mss = 1400
		}
		quoted := buildQuotedIPv4TCP(testSrcIP, p.dstIP, buildQuotedTCP(p.srcPort, p.dstPort, 6, mssOption(mss)))
		if p.ttl == 4 {
			return p.replyFromICMP(p.dstIP, icmpErrorTimeExceeded, quoted)
		}
		return p.replyFromICMP(testHopIP, icmpErrorTimeExceeded, quoted)
	})

	result, err := newMSSClampTestClient(5201).RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 30})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.MSSClampDetected || result.MSSClampHop != 2 {
		t.Errorf("expected clamp detected at hop 2, got detected=%v hop=%d", result.MSSClampDetected, result.MSSClampHop)
	}
	if len(result.MSSClampResults) != 4 {
		t.Errorf("expected 4 hops (stop at destination), got %d", len(result.MSSClampResults))
	}
	if got := result.MSSClampResults[1]; !got.Clamped || got.ReceivedMSS != 1400 {
		t.Errorf("hop 2: got %+v, want Clamped with ReceivedMSS 1400", got)
	}
}

func TestMSSClampLoopHonoursMaxTTLOnSilence(t *testing.T) {
	useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		return p.timeoutReply(), nil
	})

	result, err := newMSSClampTestClient(5201).RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.MSSClampResults) != 5 {
		t.Fatalf("expected exactly MaxTTL (5) hops, got %d", len(result.MSSClampResults))
	}
	for i, hop := range result.MSSClampResults {
		if hop.TTL != i+1 || hop.Error != mssProbeTimeoutError || hop.HopAddress != "" {
			t.Errorf("hop %d: got %+v", i+1, hop)
		}
	}
}

func TestMSSClampLoopRecordsProbeErrorsPerHop(t *testing.T) {
	useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		if p.ttl == 2 {
			return nil, errors.New("failed to send probe: network is unreachable")
		}
		return p.timeoutReply(), nil
	})

	result, err := newMSSClampTestClient(5201).RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 3})
	if err != nil {
		t.Fatalf("a per-hop send error must not fail the whole test: %v", err)
	}
	if len(result.MSSClampResults) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(result.MSSClampResults))
	}
	if hop := result.MSSClampResults[1]; !strings.Contains(hop.Error, "network is unreachable") || hop.TTL != 2 || hop.OriginalMSS != 1460 {
		t.Errorf("hop 2 should carry the send error, got %+v", hop)
	}
}

func TestMSSClampProberSetupErrorIsReturned(t *testing.T) {
	orig := newMSSClampProber
	newMSSClampProber = func(srcIP, dstIP net.IP, dstPort uint16) (mssClampProber, error) {
		return nil, errors.New("failed to create raw TCP socket: operation not permitted")
	}
	t.Cleanup(func() { newMSSClampProber = orig })

	result, err := newMSSClampTestClient(5201).RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 3})
	if err == nil || !strings.Contains(err.Error(), "operation not permitted") {
		t.Fatalf("expected the setup error to be returned, got result %+v, err %v", result, err)
	}
}

func TestMSSClampRejectsInvalidServerPort(t *testing.T) {
	fake := useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		return p.timeoutReply(), nil
	})
	_, err := newMSSClampTestClient(0).RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 3})
	if err == nil || !strings.Contains(err.Error(), "invalid server TCP port") {
		t.Fatalf("expected invalid port error, got %v", err)
	}
	if len(fake.probes) != 0 {
		t.Error("no probe must be sent with an invalid port")
	}
}

// A walk over silent hops takes up to 75 seconds; a cancel ends it at the
// next hop.
func TestMSSClampLoopStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := useFakeMSSClampProber(t, func(p *mssProbe) (*mssProbeReply, error) {
		if p.ttl == 3 {
			cancel()
		}
		return nil, errors.New("no reply")
	})
	c := newMSSClampTestClient(5201)
	c.SetContext(ctx)
	_, err := c.RunMSSClampTest(common.MSSClampTestParams{OriginalMSS: 1460, MaxTTL: 30})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want %v", err, context.Canceled)
	}
	if len(fake.probes) != 3 || !fake.closed {
		t.Fatalf("%d hops probed, prober closed %v; want 3 and true", len(fake.probes), fake.closed)
	}
}
