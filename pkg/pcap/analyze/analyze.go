// Package analyze decodes captures, maintains flow state, and runs caller-selected analyzers.
package analyze

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/common"
)

// DefaultAutoMaxBytes caps how much of the run's own capture the post-run
// analysis reads (--pcap-analyze), so it costs seconds, not minutes, after
// a long run.
const DefaultAutoMaxBytes int64 = 256 << 20

// Analyzer analyzes one capture. The core calls Observe for every decoded
// TCP or UDP packet in capture order (the Packet is reused: copy what you
// keep), then Finish once with what is known about the capture as a whole.
// Each capture gets a fresh instance.
type Analyzer interface {
	Name() string
	Observe(p *Packet)
	Finish(env *Env) Result
}

// Side says which capture of a pair a packet comes from.
type Side uint8

const (
	// SideLocal is the capture given first (usually this host's).
	SideLocal Side = 0
	// SidePeer is the other end's capture of the same flows.
	SidePeer Side = 1
)

// PairAnalyzer compares two captures of the same flows, taken at different
// points of the path. One instance sees every packet of the local capture,
// then every packet of the peer capture, then finishes with both
// environments. Flow pointers belong to their own capture's table.
type PairAnalyzer interface {
	Name() string
	Observe(side Side, p *Packet)
	Finish(local, peer *Env) Result
}

// Factory makes an Analyzer; the registry lists one per analyzer.
type Factory struct {
	Name string
	New  func() Analyzer
}

// PairFactory makes a PairAnalyzer.
type PairFactory struct {
	Name string
	New  func() PairAnalyzer
}

// Result is what an analyzer reports. The core sets each finding's
// Analyzer when it is empty and marshals Detail (any JSON-encodable value,
// nil for none) into the report.
type Result struct {
	Summary  string
	Findings []common.PCAPFinding
	Detail   any
}

// FlowLabel names the flows a test or an investigation made, so findings
// say "tcp large" instead of a 4-tuple and investigation traffic (resets
// on purpose, TTL-limited SYNs) is not reported as loss.
type FlowLabel struct {
	Label string
	// Investigation marks flows of an investigation (trials, walks); they
	// are excluded from loss findings.
	Investigation bool
	// Proto is 6 or 17; 0 matches either.
	Proto uint8
	// Local is the exact client-side ip:port (TCPStreamDiag.LocalAddr),
	// optional.
	Local netip.AddrPort
	// ServerPort, optional, must be the flow's server port.
	ServerPort uint16
	// From and To bound the flow's first packet, widened by a second on
	// each side; zero leaves that side open.
	From, To time.Time
}

// Options control an analysis.
type Options struct {
	// From and To bound the packets analyzed (zero = unbounded); packets
	// outside are skipped before they are decoded.
	From, To time.Time
	// LocalAddrs are the capturing host's addresses; they override any
	// inference.
	LocalAddrs []netip.Addr
	// UseHostAddrs, when LocalAddrs is empty, tries this host's interface
	// addresses first.
	UseHostAddrs bool
	// MaxBytes stops before the file that would take the bytes read past
	// it (0 = unlimited); a single larger file is read up to it.
	MaxBytes int64
	// Labels name flows: the first match wins, an exact Local first, then
	// protocol, server port and time.
	Labels        []FlowLabel
	Analyzers     []Factory
	PairAnalyzers []PairFactory // only used by AnalyzePair
}

// oneCaptureNote is on every single-capture analysis: one capture point
// cannot place anything on a hop.
const oneCaptureNote = "One capture point: loss and changes are placed before or after this host, not on a hop; add the other end's capture with --analyze-pcap-peer to compare."

// Analyze reads in and runs opts.Analyzers over it. It returns an error
// only when no file of in could be read as a capture; everything else
// (missing segments, a partial last record, the read cap, an interrupt) is
// a note on the report.
func Analyze(ctx context.Context, in Input, opts Options) (*common.PCAPAnalysis, error) {
	start := time.Now()
	p := newPass(ctx, in, opts, SideLocal, nil)
	if err := p.run(); err != nil {
		return nil, err
	}
	env := p.finish()
	rep := p.report(env, p.finishSingle(env), true)
	rep.AnalysisMs = millis(time.Since(start))
	return rep, nil
}

// AnalyzePair analyzes two captures of the same flows: each with the
// single-capture analyzers of its own options, and both with
// lopts.PairAnalyzers. It returns [local, peer]; the pair analyzers'
// reports and findings go on the local one, whose PeerSource names the
// peer capture.
func AnalyzePair(ctx context.Context, local, peer Input, lopts, popts Options) ([]common.PCAPAnalysis, error) {
	start := time.Now()
	pairs := make([]*pairRun, 0, len(lopts.PairAnalyzers))
	for _, f := range lopts.PairAnalyzers {
		pairs = append(pairs, &pairRun{name: f.Name, a: f.New()})
	}
	lp := newPass(ctx, local, lopts, SideLocal, pairs)
	if err := lp.run(); err != nil {
		return nil, err
	}
	pp := newPass(ctx, peer, popts, SidePeer, pairs)
	if err := pp.run(); err != nil {
		return nil, err
	}
	lenv, penv := lp.finish(), pp.finish()
	lres := lp.finishSingle(lenv)
	pres := pp.finishSingle(penv)
	for _, pr := range pairs {
		lres = append(lres, pr.finish(lenv, penv))
	}
	l := lp.report(lenv, lres, false)
	l.PeerSource = peer.Source
	r := pp.report(penv, pres, false)
	l.AnalysisMs = millis(time.Since(start))
	r.AnalysisMs = l.AnalysisMs
	return []common.PCAPAnalysis{*l, *r}, nil
}

func millis(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// passStats counts what one pass read.
type passStats struct {
	// records counts every record read, packets those inside the window,
	// decoded the ones handed to the analyzers.
	records, packets, decoded int64
	bytes                     int64
	undecoded                 [decodeResults]int64
}

// pass reads one Input.
type pass struct {
	ctx    context.Context
	in     Input
	opts   Options
	side   Side
	single []*analyzerRun
	pairs  []*pairRun

	dec   decoder
	pkt   Packet
	order reorder
	flows *flowTable
	ttl   *ttlStats

	stats       passStats
	notes       []string
	files       []string
	first, last time.Time
	snapLen     int
	incomplete  bool
	capNoted    bool
	// denied is set when a file could not be opened for lack of
	// permission; one note says how to read them.
	denied bool

	localNote  string
	localAddrs []netip.Addr
}

func newPass(ctx context.Context, in Input, opts Options, side Side, pairs []*pairRun) *pass {
	p := &pass{ctx: ctx, in: in, opts: opts, side: side, pairs: pairs,
		flows: newFlowTable(opts.Labels), ttl: newTTLStats()}
	p.order.emit = p.packet
	for _, f := range opts.Analyzers {
		p.single = append(p.single, &analyzerRun{name: f.Name, a: f.New()})
	}
	return p
}

func (p *pass) note(format string, args ...any) {
	p.notes = append(p.notes, fmt.Sprintf(format, args...))
}

func (p *pass) noteSnapLen(n int) { p.snapLen = max(p.snapLen, n) }

// capReached ends the pass at the read cap.
func (p *pass) capReached() {
	p.incomplete = true
	if p.capNoted {
		return
	}
	p.capNoted = true
	p.note("stopped after %.0f MB (--pcap-analyze cap %d MB); later packets were not analyzed",
		float64(p.stats.bytes)/(1<<20), p.opts.MaxBytes>>20)
}

// fileSize is f's size now (a live set's open segment grows), or what the
// index said when it cannot be read.
func fileSize(f File) int64 {
	if st, err := os.Stat(f.Path); err == nil {
		return st.Size()
	}
	return f.Bytes
}

func (p *pass) run() error {
	if len(p.in.Files) == 0 {
		return fmt.Errorf("%s: no capture files to analyze", p.in.Source)
	}
	for _, f := range p.in.Files {
		if p.ctx.Err() != nil {
			p.incomplete = true
			p.note("analysis interrupted; %s and later files were not analyzed", f.Path)
			break
		}
		if max := p.opts.MaxBytes; max > 0 && p.stats.bytes > 0 && p.stats.bytes+fileSize(f) > max {
			p.capReached()
			break
		}
		if errors.Is(p.readFile(f.Path), errStop) {
			break
		}
	}
	p.order.flush()
	if p.denied {
		p.note("%s.", permissionHint)
	}
	if len(p.files) == 0 && !p.incomplete {
		return fmt.Errorf("no file could be read as a capture: %s", strings.Join(p.notes, "; "))
	}
	return nil
}

func (p *pass) packet(data []byte, ci gopacket.CaptureInfo, link uint32) {
	p.stats.packets++
	ts := ci.Timestamp
	if p.first.IsZero() || ts.Before(p.first) {
		p.first = ts
	}
	if ts.After(p.last) {
		p.last = ts
	}
	pk := &p.pkt
	if res := p.dec.decode(pk, data, ci, link); res != decodedOK {
		p.stats.undecoded[res]++
		return
	}
	pk.Index = p.stats.packets - 1
	if p.flows.assign(pk) == nil {
		return
	}
	p.ttl.observe(pk)
	p.stats.decoded++
	for _, r := range p.single {
		r.observe(pk)
	}
	for _, r := range p.pairs {
		r.observe(p.side, pk)
	}
}

// finish resolves locality and builds the capture's Env.
func (p *pass) finish() *Env {
	flows := p.flows.all
	slices.SortStableFunc(flows, func(a, b *Flow) int { return a.First.Compare(b.First) })
	modes := p.ttl.modes()
	seen := make(map[netip.Addr]struct{}, len(modes))
	for a := range modes {
		seen[a] = struct{}{}
	}
	for _, f := range flows {
		seen[f.Client.Addr()] = struct{}{}
		seen[f.Server.Addr()] = struct{}{}
	}
	lr := resolveLocality(&p.opts, seen, modes, flows)
	p.localNote, p.localAddrs = lr.note, lr.local
	env := &Env{
		Label: p.in.Label, Source: p.in.Source,
		First: p.first, Last: p.last,
		SnapLen: p.snapLen, HeadersOnly: headersOnly(p.snapLen),
		Packets: p.stats.packets, Incomplete: p.incomplete,
		LocalBy: lr.by,
		local:   make(map[netip.Addr]bool, len(lr.local)),
		mtu:     lr.mtu,
		flows:   flows,
	}
	for _, a := range lr.local {
		env.local[a] = true
	}
	env.markProbes()
	return env
}

// headersOnly reports whether a snapshot length cannot hold a full-size
// Ethernet frame, so payload sizes come from the records' original
// lengths.
func headersOnly(snap int) bool { return snap > 0 && snap < 1514 }

// namedResult is one analyzer's result in registry order.
type namedResult struct {
	name   string
	res    Result
	failed string
}

func (p *pass) finishSingle(env *Env) []namedResult {
	out := make([]namedResult, 0, len(p.single))
	for _, r := range p.single {
		out = append(out, r.finish(env))
	}
	return out
}

// analyzerRun shields the analysis from an analyzer that panics: it is
// disabled and reported as failed, and the others' results still come out
// (after a run, a crash here would lose the whole run's output).
type analyzerRun struct {
	name   string
	a      Analyzer
	failed string
}

func (r *analyzerRun) observe(p *Packet) {
	if r.failed != "" {
		return
	}
	defer func() {
		if v := recover(); v != nil {
			r.failed = fmt.Sprintf("failed at packet %d: %v", p.Index, v)
			iqlog.Debugf("pcap analyzer %s %s\n%s", r.name, r.failed, debug.Stack())
		}
	}()
	r.a.Observe(p)
}

func (r *analyzerRun) finish(env *Env) (out namedResult) {
	out.name = r.name
	if r.failed != "" {
		out.failed = r.failed
		return out
	}
	defer func() {
		if v := recover(); v != nil {
			out.failed = fmt.Sprintf("failed when finishing: %v", v)
			iqlog.Debugf("pcap analyzer %s %s\n%s", r.name, out.failed, debug.Stack())
		}
	}()
	out.res = r.a.Finish(env)
	return out
}

// pairRun is analyzerRun for a PairAnalyzer.
type pairRun struct {
	name   string
	a      PairAnalyzer
	failed string
}

func (r *pairRun) observe(side Side, p *Packet) {
	if r.failed != "" {
		return
	}
	defer func() {
		if v := recover(); v != nil {
			r.failed = fmt.Sprintf("failed at packet %d: %v", p.Index, v)
			iqlog.Debugf("pcap pair analyzer %s %s\n%s", r.name, r.failed, debug.Stack())
		}
	}()
	r.a.Observe(side, p)
}

func (r *pairRun) finish(local, peer *Env) (out namedResult) {
	out.name = r.name
	if r.failed != "" {
		out.failed = r.failed
		return out
	}
	defer func() {
		if v := recover(); v != nil {
			out.failed = fmt.Sprintf("failed when finishing: %v", v)
			iqlog.Debugf("pcap pair analyzer %s %s\n%s", r.name, out.failed, debug.Stack())
		}
	}()
	out.res = r.a.Finish(local, peer)
	return out
}
