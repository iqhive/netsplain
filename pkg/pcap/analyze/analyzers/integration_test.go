package analyzers_test

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzers"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

var (
	local  = netip.MustParseAddr("192.0.2.50")
	server = netip.MustParseAddrPort("203.0.113.50:5201")
)

const (
	seg = 1448
	rtt = 20 * time.Millisecond
)

func clientPort(p uint16) netip.AddrPort { return netip.AddrPortFrom(local, p) }

// The registered analyzers read one capture together: every fact is
// reported once, by the analyzer that owns it, in the same wording and
// number format, sorted by severity, and the console shows only what
// needs attention.
func TestAnalyzersTogether(t *testing.T) {
	rep := analyzetest.Run(t, richCapture(t), analyze.Options{LocalAddrs: []netip.Addr{local}}, analyzers.Single()...)

	var names []string
	for _, a := range rep.Analyzers {
		names = append(names, a.Name)
	}
	if want := []string{"tcp-loss", "handshake", "marking", "udp-seq"}; !slices.Equal(names, want) {
		t.Fatalf("analyzers %v, want %v", names, want)
	}

	upload, download, refused, retried := flowID(51000), flowID(51001), flowID(51002), flowID(51003)
	want := map[string]struct {
		analyzer string
		severity common.Severity
		flow     string
	}{
		"tcp-upstream-loss":  {"tcp-loss", common.SeverityWarning, download},
		"tcp-reset":          {"tcp-loss", common.SeverityInfo, download},
		"syn-retransmitted":  {"handshake", common.SeverityWarning, retried},
		"syn-data-not-acked": {"handshake", common.SeverityWarning, upload},
		"syn-refused":        {"handshake", common.SeverityWarning, refused},
		"ecn-ce-marked":      {"marking", common.SeverityWarning, download},
		"udp-upstream-loss":  {"udp-seq", common.SeverityWarning, "udp 192.0.2.50:40000>203.0.113.50:5201"},
	}
	for _, f := range rep.Findings {
		w, ok := want[f.Kind]
		if !ok {
			t.Errorf("unexpected %s finding %s: %s", f.Analyzer, f.Kind, f.Summary)
			continue
		}
		delete(want, f.Kind)
		if f.Analyzer != w.analyzer || f.Severity != w.severity || !slices.Equal(f.Flows, []string{w.flow}) {
			t.Errorf("%s: analyzer %s, severity %s, flows %v; want %s, %s, [%s]", f.Kind, f.Analyzer, f.Severity, f.Flows, w.analyzer, w.severity, w.flow)
		}
		if f.Peer != server.String() {
			t.Errorf("%s: peer %q", f.Kind, f.Peer)
		}

		for _, text := range append([]string{f.Summary, f.FixHint}, f.Evidence...) {
			if strings.Contains(text, local.String()) {
				t.Errorf("%s names this host by address: %q", f.Kind, text)
			}
			if strings.Contains(text, "'s's") {
				t.Errorf("%s: %q", f.Kind, text)
			}
			for _, m := range percent.FindAllString(text, -1) {
				if !wellFormedPercent(m) {
					t.Errorf("%s: percentage %q in %q is not in the shared format", f.Kind, m, text)
				}
			}
		}
	}
	for kind := range want {
		t.Errorf("no %s finding", kind)
	}

	if !slices.IsSortedFunc(rep.Findings, func(a, b common.PCAPFinding) int { return b.Severity.Rank() - a.Severity.Rank() }) {
		t.Errorf("findings are not sorted by severity: %v", analyzetest.Kinds(rep))
	}

	console := common.FormatPCAPAnalysis([]common.PCAPAnalysis{*rep}, false)
	if n := strings.Count(console, "[WARNING]"); n != len(rep.Notable()) || strings.Contains(console, "[INFO]") {
		t.Errorf("console shows %d warnings of %d notable findings:\n%s", n, len(rep.Notable()), console)
	}
	if !strings.Contains(console, "(1 info finding and per-flow detail in the JSON: pcap_analysis)") {
		t.Errorf("console does not count the info finding:\n%s", console)
	}
}

func flowID(port uint16) string { return "tcp " + clientPort(port).String() + ">" + server.String() }

var percent = regexp.MustCompile(`<?[0-9.]+%`)

// wellFormedPercent reports whether s is in analyze.FormatPercent's
// format: two decimals below 10%, one from 10%, "<0.01%" for a share two
// decimals round to zero.
func wellFormedPercent(s string) bool {
	if s == "<0.01%" {
		return true
	}
	v, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
	return err == nil && analyze.FormatPercent(v/100) == s
}

// richCapture builds synthetic traffic with a case for every analyzer.
func richCapture(t *testing.T) *analyzetest.Capture {
	c := analyzetest.New(t)

	up := analyzetest.NewTCP(c, c, clientPort(51000), server, analyzetest.ServerTTL(52))
	up.SYN(1420, analyzetest.TFOCookie(8))
	c.Advance(rtt)
	up.SYNACK(false)
	up.ACK(true)
	up.Resend(true, 1, 1420)
	for i := range 40 {
		up.Data(true, seg)
		if i%2 == 1 {
			up.ACK(false)
		}
	}
	c.Advance(rtt)
	up.ACK(false)
	up.FIN(true)
	up.FIN(false)
	up.ACK(true)

	down := analyzetest.NewTCP(c, c, clientPort(51001), server, analyzetest.ServerTTL(52))
	down.SYN(0, analyzetest.Flags(true, true, false))
	c.Advance(rtt)
	down.SYNACK(false, analyzetest.Flags(true, false, false))
	down.ACK(true)
	for i := range 400 {
		if i%40 == 20 {
			lost := down.Lose(false, seg)
			next := down.Data(false, seg, analyzetest.TOS(0x02))
			for range 3 {
				down.AckTo(true, lost, analyzetest.SACK([2]uint32{next, next + seg}))
			}
			c.Advance(rtt)
			down.Resend(false, lost, seg, analyzetest.TOS(0x02))
			down.ACK(true)
			continue
		}
		tos := uint8(0x02)
		if i%10 == 3 {
			tos = 0x03
		}
		down.Data(false, seg, analyzetest.TOS(tos))
		if i%2 == 1 {
			down.ACK(true, analyzetest.Flags(tos == 0x03 || i%10 == 5, false, false))
		}
	}
	down.RST(false)

	refused := analyzetest.NewTCP(c, c, clientPort(51002), server, analyzetest.ServerTTL(52))
	refused.SYN(0)
	c.Advance(rtt)
	refused.RST(false)

	retried := analyzetest.NewTCP(c, c, clientPort(51003), server, analyzetest.ServerTTL(52))
	retried.SYN(0)
	c.Advance(time.Second)
	retried.SYN(0)
	c.Advance(rtt)
	retried.SYNACK(false)
	retried.ACK(true)
	for range 10 {
		retried.Data(true, seg)
		retried.ACK(false)
	}
	retried.FIN(true)
	retried.FIN(false)
	retried.ACK(true)

	udpClient := clientPort(40000)
	const size = 1200
	for i := range 1000 {
		if i%50 != 25 {
			c.UDP(server, udpClient, analyzetest.UDPStamp(uint32(i), c.Now().Add(-5*time.Millisecond), size), size, analyzetest.TTL(52))
		}
		c.Advance(time.Millisecond)
	}
	for range 3 {
		rec := common.BuildUDPDownloadEnd(common.UDPDownloadEnd{PacketsSent: 1000, BytesSent: 1000 * size})
		c.UDP(server, udpClient, rec, len(rec), analyzetest.TTL(52))
		c.Advance(200 * time.Millisecond)
	}
	return c
}
