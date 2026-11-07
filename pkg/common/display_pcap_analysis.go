package common

import (
	"fmt"
	"strings"
	"time"
)

// FormatPCAPAnalysis renders the PCAP ANALYSIS section. With all unset it
// lists only notable findings and returns "" when no analysis has one; with
// all set it lists every finding, the analyzer summaries and the notes.
func FormatPCAPAnalysis(analyses []PCAPAnalysis, all bool) string {
	var blocks []string
	for i := range analyses {
		if s := formatPCAPAnalysis(&analyses[i], all); s != "" {
			blocks = append(blocks, s)
		}
	}
	if len(blocks) == 0 {
		return ""
	}
	return reportBanner("PCAP ANALYSIS") + strings.Join(blocks, "\n")
}

// PrintPCAPAnalysis prints FormatPCAPAnalysis to stdout, after a blank
// line; nothing when it is empty.
func PrintPCAPAnalysis(analyses []PCAPAnalysis, all bool) {
	if s := FormatPCAPAnalysis(analyses, all); s != "" {
		fmt.Print("\n" + s)
	}
}

func formatPCAPAnalysis(a *PCAPAnalysis, all bool) string {
	findings := a.Findings
	if !all {
		findings = a.Notable()
		if len(findings) == 0 {
			return ""
		}
	}
	var b strings.Builder
	writeWrapped(&b, "", pcapAnalysisHeader(a), "    ")
	if all {
		if a.Source != "" {
			writeWrapped(&b, "  Source: ", a.Source, "          ")
		}
		if a.PeerSource != "" {
			writeWrapped(&b, "  Compared with: ", a.PeerSource, "                 ")
		}
		if len(findings) == 0 {
			b.WriteString("  No findings.\n")
		}
	}
	for _, f := range findings {
		b.WriteString("\n")
		tag := fmt.Sprintf("[%s]", strings.ToUpper(string(f.Severity)))
		writeWrapped(&b, fmt.Sprintf("%-10s ", tag), f.Summary, "    ")
		for _, e := range f.Evidence {
			writeWrapped(&b, "    - ", e, "      ")
		}
		if f.FixHint != "" {
			writeWrapped(&b, "    Fix: ", f.FixHint, "         ")
		}
	}
	if !all {
		if n := len(a.Findings) - len(findings); n > 0 {
			noun := "findings"
			if n == 1 {
				noun = "finding"
			}
			fmt.Fprintf(&b, "\n  (%d info %s and per-flow detail in the JSON: pcap_analysis)\n", n, noun)
		}
		return b.String()
	}
	if len(a.Analyzers) > 0 {
		b.WriteString("\n  Analyzers:\n")
		for _, r := range a.Analyzers {
			summary := r.Summary
			if summary == "" {
				summary = "nothing to report"
			}
			writeWrapped(&b, "    "+r.Name+": ", summary, "      ")
		}
	}
	if len(a.Notes) > 0 {
		b.WriteString("\n  Notes:\n")
		for _, n := range a.Notes {
			writeWrapped(&b, "    - ", n, "      ")
		}
	}
	return b.String()
}

// pcapAnalysisHeader is an analysis's first line: what was analyzed, how
// many packets and when (local time).
func pcapAnalysisHeader(a *PCAPAnalysis) string {
	label := a.Label
	if label == "" {
		label = "capture"
	}
	if a.Address != "" {
		label += " (" + a.Address + ")"
	}
	unit := "packets"
	if a.Packets == 1 {
		unit = "packet"
	}
	parts := []string{fmt.Sprintf("%d %s", a.Packets, unit)}
	if !a.FirstPacket.IsZero() && !a.LastPacket.IsZero() {
		first, last := a.FirstPacket.Local(), a.LastPacket.Local()

		layout := time.TimeOnly
		if first.Format(time.DateOnly) != last.Format(time.DateOnly) {
			layout = time.DateTime
		}
		parts = append(parts, fmt.Sprintf("%s-%s (local time)", first.Format(layout), last.Format(layout)))
	}
	if a.HeadersOnly {
		parts = append(parts, "headers only")
	}
	if a.Incomplete {
		parts = append(parts, "incomplete")
	}
	return label + ": " + strings.Join(parts, ", ")
}
