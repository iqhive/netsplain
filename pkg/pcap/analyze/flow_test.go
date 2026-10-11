package analyze_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

// flowsOf analyzes c and returns its flows.
func flowsOf(t *testing.T, c *analyzetest.Capture, opts analyze.Options) ([]*analyze.Flow, *analyzetest.Recording) {
	t.Helper()
	f, rec := analyzetest.Recorder()
	analyzetest.Run(t, c, opts, f)
	return rec.Env.Flows(), rec
}

func TestFlowGenerations(t *testing.T) {
	t.Run("port reuse after a reset", func(t *testing.T) {
		c := analyzetest.New(t)
		first := analyzetest.NewTCP(c, c, client4, server4, analyzetest.ISNs(1000, 5000))
		first.Handshake()
		first.Data(true, 100)
		first.RST(true)
		c.Advance(2 * time.Second)
		second := analyzetest.NewTCP(c, c, client4, server4, analyzetest.ISNs(900000, 7000))
		second.Handshake()
		second.Data(true, 200)
		flows, rec := flowsOf(t, c, analyze.Options{})
		if len(flows) != 2 || flows[0].Gen != 1 || flows[1].Gen != 2 {
			t.Fatalf("flows %+v", flows)
		}
		if want := "tcp 192.0.2.5:51234>203.0.113.50:5201#2"; flows[1].ID != want {
			t.Fatalf("second generation id %q, want %q", flows[1].ID, want)
		}
		if flows[0].Bytes[0] != 100 || flows[1].Bytes[0] != 200 {
			t.Fatalf("bytes %v / %v", flows[0].Bytes, flows[1].Bytes)
		}
		if last := rec.Packets[len(rec.Packets)-1]; last.Flow != flows[1].ID {
			t.Fatalf("last packet on %s", last.Flow)
		}
	})
	t.Run("syn retransmission keeps the generation", func(t *testing.T) {
		c := analyzetest.New(t)
		conn := analyzetest.NewTCP(c, c, client4, server4)
		conn.SYN(0)
		c.Advance(time.Second)
		conn.SYN(0)
		conn.SYNACK(false)
		conn.ACK(true)
		flows, _ := flowsOf(t, c, analyze.Options{})
		if len(flows) != 1 || flows[0].SYNs != 2 || !flows[0].Answered || flows[0].SYNTTL != 64 || !flows[0].InitiatorKnown {
			t.Fatalf("flows %+v", flows)
		}
	})
	t.Run("udp after a long silence", func(t *testing.T) {
		c := analyzetest.New(t)
		c.UDP(client4, server4, nil, 100)
		c.Advance(61 * time.Second)
		c.UDP(client4, server4, nil, 100)
		c.Advance(30 * time.Second)
		c.UDP(server4, client4, nil, 100)
		flows, _ := flowsOf(t, c, analyze.Options{})
		if len(flows) != 2 || flows[1].Packets != [2]int64{1, 1} || !flows[0].InitiatorKnown {
			t.Fatalf("flows %+v", flows)
		}
	})
}

func TestFlowOrientation(t *testing.T) {
	t.Run("syn-ack only", func(t *testing.T) {
		c := analyzetest.New(t)
		conn := analyzetest.NewTCP(c, c, client4, server4)
		conn.SYNACK(false)
		conn.ACK(true)
		conn.Data(true, 500)
		flows, rec := flowsOf(t, c, analyze.Options{})
		if len(flows) != 1 || flows[0].Client != client4 || !flows[0].InitiatorKnown {
			t.Fatalf("flows %+v", flows)
		}
		if rec.Packets[0].FromClient || !rec.Packets[2].FromClient {
			t.Fatal("directions wrong")
		}
	})
	t.Run("mid-capture by port", func(t *testing.T) {
		c := analyzetest.New(t)
		conn := analyzetest.NewTCP(c, c, client4, server4)
		conn.Data(false, 1448)
		conn.ACK(true)
		flows, rec := flowsOf(t, c, analyze.Options{})
		if len(flows) != 1 || flows[0].Client != client4 || flows[0].Server != server4 || flows[0].InitiatorKnown {
			t.Fatalf("flows %+v", flows)
		}
		if rec.Packets[0].FromClient || flows[0].Bytes[1] != 1448 {
			t.Fatalf("download not oriented server to client: %+v", flows[0])
		}
	})
}

// An investigation trial is recognised by its request in the SYN data
// and excluded; labels name flows by exact client address first, then by
// server port and time, and investigation labels exclude their flows.
func TestFlowTrialAndLabels(t *testing.T) {
	c := analyzetest.New(t)
	trial := analyzetest.NewTCP(c, c, netip.MustParseAddrPort("192.0.2.5:40001"), server4)
	trial.SYN(60, analyzetest.Prefix([]byte(common.TrialRequestPrefix+`"arm":"tfo_early"}`)))
	trial.SYNACK(true)
	trial.RST(true)

	c.Advance(5 * time.Second)
	testStart := c.Now()
	exact := analyzetest.NewTCP(c, c, netip.MustParseAddrPort("192.0.2.5:40002"), server4)
	exact.Handshake()
	exact.Data(true, 1000)
	other := analyzetest.NewTCP(c, c, netip.MustParseAddrPort("192.0.2.5:40003"), server4)
	other.Handshake()
	udp := netip.MustParseAddrPort("192.0.2.5:40004")
	c.UDP(udp, netip.MustParseAddrPort("203.0.113.50:5201"), nil, 1200)
	testEnd := c.Now()

	c.Advance(30 * time.Second)
	inv := analyzetest.NewTCP(c, c, netip.MustParseAddrPort("192.0.2.5:40005"), server4)
	inv.Handshake()

	opts := analyze.Options{Labels: []analyze.FlowLabel{
		{Label: "tcp large", Proto: 6, Local: netip.MustParseAddrPort("192.0.2.5:40002")},
		{Label: "tfo-path investigation", Investigation: true, From: testEnd.Add(10 * time.Second), To: c.Now()},
		{Label: "tcp medium", Proto: 6, ServerPort: 5201, From: testStart, To: testEnd},
		{Label: "udp small", Proto: 17, ServerPort: 5201, From: testStart, To: testEnd},
	}}
	flows, rec := flowsOf(t, c, opts)
	env := rec.Env
	if len(flows) != 5 {
		t.Fatalf("%d flows", len(flows))
	}
	want := []struct {
		label, excluded string
	}{
		{"", "investigation trial"},
		{"tcp large", ""},
		{"tcp medium", ""},
		{"udp small", ""},
		{"tfo-path investigation", "investigation"},
	}
	for i, w := range want {
		f := flows[i]
		if f.Label != w.label || env.Excluded(f) != w.excluded {
			t.Errorf("flow %d %s: label %q excluded %q, want %q %q", i, f.ID, f.Label, env.Excluded(f), w.label, w.excluded)
		}
	}
	if !flows[0].Trial {
		t.Error("trial not recognised from its SYN data")
	}
	if got := env.FlowName(flows[1]); got != "tcp large (192.0.2.5:40002 > 203.0.113.50:5201)" {
		t.Errorf("FlowName = %q", got)
	}
}
