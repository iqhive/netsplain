package analyzetest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/internal/hostif"
)

// HostInterfaces makes this host's interface addresses addr -> MTU for one
// test, so that Options.UseHostAddrs (the post-run analysis) finds them
// whatever host the test runs on. Not for parallel tests: the list is one
// variable for the whole process.
func HostInterfaces(t testing.TB, addrs map[string]int) {
	t.Helper()
	list := make([]hostif.Addr, 0, len(addrs))
	for a, mtu := range addrs {
		list = append(list, hostif.Addr{Addr: netip.MustParseAddr(a).Unmap(), MTU: mtu})
	}
	saved := hostif.List
	hostif.List = func() ([]hostif.Addr, error) { return list, nil }
	t.Cleanup(func() { hostif.List = saved })
}

// Run analyzes c with opts and the given factories (added to
// opts.Analyzers) and fails the test on an error.
func Run(t testing.TB, c *Capture, opts analyze.Options, f ...analyze.Factory) *common.PCAPAnalysis {
	t.Helper()
	opts.Analyzers = append(opts.Analyzers, f...)
	rep, err := analyze.Analyze(context.Background(), analyze.FileInput("capture", c.Path()), opts)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return rep
}

// RunPair analyzes local and peer as two ends of the same flows with the
// pair analyzer pf, and both with the factories f.
func RunPair(t testing.TB, local, peer *Capture, lopts, popts analyze.Options, pf analyze.PairFactory, f ...analyze.Factory) []common.PCAPAnalysis {
	t.Helper()
	lopts.Analyzers = append(lopts.Analyzers, f...)
	popts.Analyzers = append(popts.Analyzers, f...)
	lopts.PairAnalyzers = append(lopts.PairAnalyzers, pf)
	reps, err := analyze.AnalyzePair(context.Background(),
		analyze.FileInput("capture", local.Path()), analyze.FileInput("peer capture", peer.Path()), lopts, popts)
	if err != nil {
		t.Fatalf("AnalyzePair: %v", err)
	}
	return reps
}

// Finding returns the report's first finding of kind, or nil.
func Finding(rep *common.PCAPAnalysis, kind string) *common.PCAPFinding {
	for i := range rep.Findings {
		if rep.Findings[i].Kind == kind {
			return &rep.Findings[i]
		}
	}
	return nil
}

// Kinds lists the report's finding kinds in report order.
func Kinds(rep *common.PCAPAnalysis) []string {
	out := make([]string, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		out = append(out, f.Kind)
	}
	return out
}

// Detail decodes the named analyzer's detail into v, failing the test
// when the analyzer is missing or its detail does not decode.
func Detail(t testing.TB, rep *common.PCAPAnalysis, analyzer string, v any) {
	t.Helper()
	for _, a := range rep.Analyzers {
		if a.Name != analyzer {
			continue
		}
		if len(a.Detail) == 0 {
			t.Fatalf("analyzer %s has no detail", analyzer)
		}
		if err := json.Unmarshal(a.Detail, v); err != nil {
			t.Fatalf("analyzer %s detail: %v", analyzer, err)
		}
		return
	}
	t.Fatalf("no analyzer %s in the report", analyzer)
}

// Seen is a copy of what an analyzer was handed for one packet.
type Seen struct {
	Index               int64
	Time                time.Time
	Src, Dst            netip.AddrPort
	IPVersion           uint8
	VLANs               int
	TTL, TOS            uint8
	DF, Fragment        bool
	CaptureLen, WireLen int
	Truncated           bool
	UDP                 bool
	SYN, ACK, FIN, RST  bool
	Seq, Ack            uint32
	PayloadLen          int
	Payload             []byte
	Flow                string
	FromClient          bool
	Options             common.TCPOptions
}

// Recording is what a Recorder saw: every packet, and the Env it was
// finished with.
type Recording struct {
	Packets []Seen
	Env     *analyze.Env
}

// Recorder is an analyzer that copies every packet it is handed, for
// tests of the core and of fixtures.
func Recorder() (analyze.Factory, *Recording) {
	rec := &Recording{}
	return analyze.Factory{Name: "recorder", New: func() analyze.Analyzer { return &recorder{rec: rec} }}, rec
}

type recorder struct{ rec *Recording }

func (r *recorder) Name() string { return "recorder" }

func (r *recorder) Observe(p *analyze.Packet) {
	s := Seen{
		Index: p.Index, Time: p.Timestamp,
		Src: netip.AddrPortFrom(p.Src, p.SrcPort), Dst: netip.AddrPortFrom(p.Dst, p.DstPort),
		IPVersion: p.IPVersion, VLANs: p.VLANs, TTL: p.TTL, TOS: p.TOS, DF: p.DF, Fragment: p.Fragment,
		CaptureLen: p.CaptureLen, WireLen: p.WireLen, Truncated: p.Truncated(),
		UDP: p.UDP != nil, PayloadLen: p.PayloadLen, Payload: append([]byte(nil), p.Payload...),
		Flow: p.Flow.ID, FromClient: p.FromClient,
	}
	if t := p.TCP; t != nil {
		s.SYN, s.ACK, s.FIN, s.RST, s.Seq, s.Ack = t.SYN, t.ACK, t.FIN, t.RST, t.Seq, t.Ack
		s.Options = p.TCPOptions()
	}
	r.rec.Packets = append(r.rec.Packets, s)
}

func (r *recorder) Finish(env *analyze.Env) analyze.Result {
	r.rec.Env = env
	return analyze.Result{Summary: fmt.Sprintf("%d packets", len(r.rec.Packets))}
}
