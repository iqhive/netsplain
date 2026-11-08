package analyze

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

const (
	// maxFindingsPerAnalyzer keeps one analyzer from flooding the report;
	// the rest is counted in its summary and its detail still has them.
	maxFindingsPerAnalyzer = 32
	// maxFindingFlows bounds a finding's flow ids.
	maxFindingFlows = 10
	// windowStartGap is how far after the window start the first packet
	// may come before the report says why the capture starts late.
	windowStartGap = 5 * time.Second
)

// report builds the capture's PCAPAnalysis from the pass and the
// analyzers' results (in registry order). single adds the note on what one
// capture point cannot show.
func (p *pass) report(env *Env, results []namedResult, single bool) *common.PCAPAnalysis {
	rep := &common.PCAPAnalysis{
		Label:       p.in.Label,
		Source:      p.in.Source,
		Files:       p.files,
		From:        p.opts.From,
		To:          p.opts.To,
		FirstPacket: p.first,
		LastPacket:  p.last,
		Packets:     p.stats.packets,
		Decoded:     p.stats.decoded,
		Bytes:       p.stats.bytes,
		SnapLen:     p.snapLen,
		HeadersOnly: env.HeadersOnly,
		Flows:       len(env.flows),
		LocalBy:     env.LocalBy,
		Incomplete:  p.incomplete,
		Analyzers:   []common.PCAPAnalyzerReport{},
	}
	for _, a := range p.localAddrs {
		rep.LocalAddrs = append(rep.LocalAddrs, a.String())
	}

	if single {
		rep.Notes = append(rep.Notes, oneCaptureNote)
	}
	if p.localNote != "" {
		rep.Notes = append(rep.Notes, p.localNote)
	}
	rep.Notes = append(rep.Notes, p.in.Notes...)
	rep.Notes = append(rep.Notes, p.notes...)
	rep.Notes = append(rep.Notes, p.coverageNotes()...)

	type ranked struct {
		f     common.PCAPFinding
		order int
	}
	var all []ranked
	for i, r := range results {
		ar := common.PCAPAnalyzerReport{Name: r.name, Summary: r.res.Summary}
		if r.failed != "" {
			ar.Summary = "analysis " + r.failed
			rep.Notes = append(rep.Notes, fmt.Sprintf("The %s analyzer %s; its findings are missing.", r.name, r.failed))
			rep.Analyzers = append(rep.Analyzers, ar)
			continue
		}
		findings := append([]common.PCAPFinding(nil), r.res.Findings...)
		sort.SliceStable(findings, func(a, b int) bool {
			return findings[a].Severity.Rank() > findings[b].Severity.Rank()
		})
		if n := len(findings) - maxFindingsPerAnalyzer; n > 0 {
			findings = findings[:maxFindingsPerAnalyzer]
			more := fmt.Sprintf("and %s not listed", plural(int64(n), "more finding", "more findings"))
			switch {
			case ar.Summary == "":
				ar.Summary = more

			default:
				ar.Summary += "; " + more
			}
		}
		for _, f := range findings {
			if f.Analyzer == "" {
				f.Analyzer = r.name
			}
			if len(f.Flows) > maxFindingFlows {
				f.Flows = f.Flows[:maxFindingFlows]
			}
			all = append(all, ranked{f, i})
		}
		if r.res.Detail != nil {
			data, err := json.Marshal(r.res.Detail)
			switch {
			case err != nil:
				rep.Notes = append(rep.Notes, fmt.Sprintf("The %s analyzer's detail could not be encoded: %v.", r.name, err))

			default:
				ar.Detail = data
			}
		}
		rep.Analyzers = append(rep.Analyzers, ar)
	}
	sort.SliceStable(all, func(a, b int) bool {
		x, y := all[a], all[b]
		if rx, ry := x.f.Severity.Rank(), y.f.Severity.Rank(); rx != ry {
			return rx > ry
		}
		if x.order != y.order {
			return x.order < y.order
		}
		return x.f.Summary < y.f.Summary
	})
	for _, r := range all {
		rep.Findings = append(rep.Findings, r.f)
	}
	return rep
}

// coverageNotes say what the analysis did not see: a window that starts
// before the capture, records outside the window, records not decoded and
// flows beyond the table.
func (p *pass) coverageNotes() []string {
	var notes []string
	from := p.opts.From
	switch {
	case p.in.Evicted > 0:
		start := "has no packets left"
		if !p.first.IsZero() {
			start = "starts at " + p.first.Format(time.RFC3339)
		}
		gone := "first segment was"
		if p.in.Evicted > 1 {
			gone = fmt.Sprintf("first %d segments were", p.in.Evicted)
		}
		notes = append(notes, fmt.Sprintf("The capture's %s rotated out of the ring before this analysis, so it %s and the traffic before that is missing; a larger --pcap-ring-mb keeps more.",
			gone, start))
	case !from.IsZero() && !p.first.IsZero() && p.first.Sub(from) > windowStartGap:
		notes = append(notes, fmt.Sprintf("The capture starts at %s, after the window start %s: the capture had not started or saw no traffic before then.",
			p.first.Format(time.RFC3339), from.Format(time.RFC3339)))
	}
	if p.stats.records > 0 && p.stats.packets == 0 {
		notes = append(notes, fmt.Sprintf("None of the %d records read lies inside the window.", p.stats.records))
	}
	var parts []string
	var total int64
	for _, u := range []struct {
		res  decodeResult
		what string
	}{
		{undecodedNonIP, "not IPv4 or IPv6"},
		{undecodedFragment, "non-first IP fragments"},
		{undecodedTruncated, "cut short inside the IP or transport header"},
		{undecodedProto, "neither TCP nor UDP (ICMP and the like)"},
		{undecodedMalformed, "with malformed headers"},
	} {
		if n := p.stats.undecoded[u.res]; n > 0 {
			total += n
			parts = append(parts, fmt.Sprintf("%d %s", n, u.what))
		}
	}
	if total > 0 {
		were := "were"
		if total == 1 {
			were = "was"
		}
		notes = append(notes, fmt.Sprintf("%s %s not analyzed: %s.", plural(total, "packet", "packets"), were, strings.Join(parts, ", ")))
	}
	if n := p.flows.untracked; n > 0 {
		notes = append(notes, fmt.Sprintf("The flow table is full (%d flows): %d packets of later flows were not analyzed.", maxFlows, n))
	}
	return notes
}

// plural is "1 packet" or "3 packets".
func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
