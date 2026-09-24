package common

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	// reportWidth matches the summary banner.
	reportWidth = 100
	// reportLabelWidth is the label column of an investigation block
	// ("  Triggered by: "); values wrap to the rest of the line.
	reportLabelWidth = 16
)

// FormatProblems renders the detected-problems section; "" when there are
// none. It cannot tell which problems were investigated: use
// FormatProblemsInvestigated (or FormatProblemsAndInvestigations) to get
// the "-> investigating" lines.
func FormatProblems(problems []DetectedProblem) string {
	return formatProblems(problems, nil)
}

// FormatProblemsInvestigated renders the detected-problems section alone,
// marking each problem an investigation in investigations ran for (or was
// skipped for), for callers that lay the investigations out themselves,
// such as the TUI.
func FormatProblemsInvestigated(problems []DetectedProblem, investigations []TestResult) string {
	return formatProblems(problems, investigations)
}

// FormatInvestigationResults renders one block per investigation result
// (TestResult.Investigation set); "" when there are none.
func FormatInvestigationResults(investigations []TestResult) string {
	var blocks []string
	for i := range investigations {
		if investigations[i].Investigation == nil {
			continue
		}
		blocks = append(blocks, formatInvestigation(&investigations[i]))
	}
	if len(blocks) == 0 {
		return ""
	}
	return reportBanner("INVESTIGATIONS") + strings.Join(blocks, "\n")
}

// FormatProblemsAndInvestigations renders both sections, marking each
// problem an investigation ran for; "" when both are empty.
func FormatProblemsAndInvestigations(problems []DetectedProblem, investigations []TestResult) string {
	p := formatProblems(problems, investigations)
	inv := FormatInvestigationResults(investigations)
	switch {
	case p == "":
		return inv
	case inv == "":
		return p
	}
	return p + "\n" + inv
}

// PrintInvestigationResults prints both sections to stdout (nothing when
// both are empty), after the test results summary. The wrapped modes
// (mss-clamp, dscp-map) are followed by their test's own table.
func PrintInvestigationResults(problems []DetectedProblem, investigations []TestResult) {
	if s := formatProblems(problems, investigations); s != "" {
		fmt.Print("\n" + s)
	}
	var shown []TestResult
	for _, r := range investigations {
		if r.Investigation != nil {
			shown = append(shown, r)
		}
	}
	if len(shown) == 0 {
		return
	}
	fmt.Print("\n" + reportBanner("INVESTIGATIONS"))
	for i := range shown {
		if i > 0 {
			fmt.Println()
		}
		r := &shown[i]
		fmt.Print(formatInvestigation(r))
		if !investigationHasData(r) {
			continue
		}
		switch r.Investigation.Mode {
		case InvestigationModeMSSClamp:
			DisplayMSSClampResults([]TestResult{*r})
		case InvestigationModeDSCPMap:
			DisplayQoSResults([]TestResult{*r})
		}
	}
}

// reportBanner is the summary's banner: a rule, the centred title, a rule.
func reportBanner(title string) string {
	rule := strings.Repeat("=", reportWidth)
	pad := (reportWidth - len(title)) / 2
	if pad < 0 {
		pad = 0
	}
	return rule + "\n" + strings.Repeat(" ", pad) + title + "\n" + rule + "\n"
}

func formatProblems(problems []DetectedProblem, investigations []TestResult) string {
	if len(problems) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(reportBanner("DETECTED PROBLEMS"))
	for i, p := range problems {
		if i > 0 {
			b.WriteString("\n")
		}
		head := fmt.Sprintf("[%s]", strings.ToUpper(string(p.Severity)))
		if p.Address != "" {
			head += " " + p.Address
		}
		writeWrapped(&b, head+"  ", p.Summary, "    ")
		for _, e := range p.Evidence {
			writeWrapped(&b, "    - ", e, "      ")
		}
		if p.FixHint != "" {
			writeWrapped(&b, "    Fix: ", p.FixHint, "         ")
		}
		if inv := investigationFor(p, investigations); inv != nil {
			switch inv.Status {
			case InvestigationSkipped:
				writeWrapped(&b, "    ", fmt.Sprintf("-> investigation skipped (%s): %s", p.Mode, inv.Reason), "       ")
			default:
				fmt.Fprintf(&b, "    -> investigating (%s)\n", p.Mode)
			}
		}
	}
	return b.String()
}

// investigationFor returns the investigation that ran for a path problem
// (same mode and address), or nil.
func investigationFor(p DetectedProblem, investigations []TestResult) *InvestigationReport {
	if !p.Investigate {
		return nil
	}
	for i := range investigations {
		inv := investigations[i].Investigation
		if inv == nil || inv.Mode != p.Mode {
			continue
		}
		addr := inv.Address
		if addr == "" {
			addr = investigations[i].Address
		}
		if p.Address == "" || addr == "" || addr == p.Address {
			return inv
		}
	}
	return nil
}

// investigationTitle names a mode in its block header.
func investigationTitle(mode string) string {
	switch mode {
	case InvestigationModeTFOPath:
		return "TCP Fast Open path investigation"
	case InvestigationModeMSSClamp:
		return "MSS clamp hop walk"
	case InvestigationModeDSCPMap:
		return "DSCP remarking map (all 64 values)"
	}
	return mode + " investigation"
}

// investigationHasData reports whether a wrapped mode produced its test's
// data (so the test's own table is worth printing).
func investigationHasData(r *TestResult) bool {
	inv := r.Investigation
	if inv == nil || (inv.Status != InvestigationCompleted && inv.Status != InvestigationPartial) {
		return false
	}
	switch inv.Mode {
	case InvestigationModeMSSClamp:
		return len(r.MSSClampResults) > 0
	case InvestigationModeDSCPMap:
		return len(r.QoSResults) > 0
	}
	return false
}

func formatInvestigation(r *TestResult) string {
	inv := r.Investigation
	var b strings.Builder

	target := inv.Address
	if target == "" {
		target = r.Address
	}
	if inv.Mode == InvestigationModeTFOPath {
		if port := investigationPort(inv); port > 0 && target != "" {
			target = joinHostPortText(target, port)
		}
	}
	meta := []string{string(inv.Status)}
	switch {
	case inv.ElapsedSeconds >= 1:
		meta = append(meta, fmt.Sprintf("%.1f s", inv.ElapsedSeconds))
	case inv.ElapsedSeconds >= 0.005 && inv.Status != InvestigationSkipped:
		meta = append(meta, fmt.Sprintf("%.2f s", inv.ElapsedSeconds))
	}
	if inv.TrafficBytes > 0 {
		meta = append(meta, fmt.Sprintf("%.1f MB", float64(inv.TrafficBytes)/1e6))
	}
	header := investigationTitle(inv.Mode)
	if target != "" {
		header += "  " + target
	}
	header += "  [" + strings.Join(meta, ", ") + "]"
	b.WriteString(header + "\n")

	switch inv.Status {
	case InvestigationSkipped, InvestigationFailed, InvestigationNotImplemented:
		writeRow(&b, "Status:", string(inv.Status))
		if inv.Reason != "" {
			writeRow(&b, "Reason:", inv.Reason)
		}
		if inv.Verdict != "" && inv.Status != InvestigationNotImplemented {
			writeRow(&b, "Verdict:", inv.Verdict)
		}
		return b.String()
	}

	writeRow(&b, "Triggered by:", triggerText(inv))
	if inv.Verdict != "" {
		writeRow(&b, "Verdict:", inv.Verdict)
	}
	if inv.Status == InvestigationPartial && inv.Reason != "" {
		writeRow(&b, "Partial:", inv.Reason)
	}
	if inv.Mode != InvestigationModeTFOPath {
		return b.String()
	}

	if rows := rateRows(inv); len(rows) > 0 {
		writeLines(&b, "How often:", rows)
	}
	writeRow(&b, "Where:", whereText(inv))
	writeRow(&b, "Flows:", flowsText(inv))
	if inv.Mechanism != "" {
		writeRow(&b, "Mechanism:", inv.Mechanism)
	}
	if inv.Confidence != "" {
		writeRow(&b, "Confidence:", inv.Confidence)
	}
	if rows := hopRows(inv.Hops); len(rows) > 0 {
		writeLines(&b, "Path:", rows)
	}
	if rows := techniqueRows(inv.Techniques); len(rows) > 0 {
		writeLines(&b, "Techniques:", rows)
	}
	for i, f := range inv.Findings {
		label := ""
		if i == 0 {
			label = "Findings:"
		}
		writeWrapped(&b, padLabel(label)+"- ", f, strings.Repeat(" ", reportLabelWidth+2))
	}
	for i, f := range inv.Fixes {
		label := ""
		if i == 0 {
			label = "Fix:"
		}
		num := fmt.Sprintf("%d. ", i+1)
		writeWrapped(&b, padLabel(label)+num, f, strings.Repeat(" ", reportLabelWidth+len(num)))
	}
	return b.String()
}

// investigationPort is the TCP port the trials used (the report has no
// port of its own).
func investigationPort(inv *InvestigationReport) int {
	for _, t := range inv.Trials {
		if t.Arm == TFOArmEarly || t.Arm == TFOArmPlain {
			return t.Port
		}
	}
	for _, t := range inv.Trials {
		if t.Port > 0 {
			return t.Port
		}
	}
	return 0
}

func joinHostPortText(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func triggerText(inv *InvestigationReport) string {
	if inv.Forced {
		if len(inv.Trigger) == 0 {
			return "forced by --investigate"
		}
	}
	var kinds []string
	seen := map[string]bool{}
	for _, p := range inv.Trigger {
		if !seen[p.Kind] {
			seen[p.Kind] = true
			kinds = append(kinds, p.Kind)
		}
	}
	text := strings.Join(kinds, ", ")
	if inv.Forced {
		text += " (also forced by --investigate)"
	}
	if text == "" {
		text = "-"
	}
	return text
}

// rateRows renders one aligned row per arm: label, rate, Wilson interval,
// failures/trials, and the Fisher p-value on the plain control row.
func rateRows(inv *InvestigationReport) []string {
	if len(inv.Rates) == 0 {
		return nil
	}
	labelW := 0
	for _, r := range inv.Rates {
		if l := len(rateLabel(r)); l > labelW {
			labelW = l
		}
	}
	pShown := false
	rows := make([]string, 0, len(inv.Rates))
	for _, r := range inv.Rates {
		row := fmt.Sprintf("%-*s  %6s  %-13s  %-7s", labelW, rateLabel(r),
			fmt.Sprintf("%.1f%%", r.Rate*100),
			fmt.Sprintf("[%.1f-%.1f%%]", r.Lower*100, r.Upper*100),
			fmt.Sprintf("%d/%d", r.Failures, r.Trials))
		if r.Arm == TFOArmPlain && inv.PValue != nil && !pShown {
			row += "  " + formatPValue(*inv.PValue)
			pShown = true
		}
		rows = append(rows, strings.TrimRight(row, " "))
	}
	return rows
}

func rateLabel(r RateEstimate) string {
	if r.Label != "" {
		return r.Label
	}
	return r.Arm
}

// formatPValue prints "p = 0.012" or "p < 0.001".
func formatPValue(p float64) string {
	if p < 0.001 {
		return "p < 0.001"
	}
	if p >= 0.995 {
		return "p = 1"
	}
	return fmt.Sprintf("p = %.3f", p)
}

func whereText(inv *InvestigationReport) string {
	if loc := inv.Location; loc != nil && loc.Description != "" {
		if loc.Method != "" {
			return loc.Description + " [" + loc.Method + "]"
		}
		return loc.Description
	}
	return "not determined: " + whereReason(inv)
}

// whereReason explains a missing location from the localisation
// techniques that did not run.
func whereReason(inv *InvestigationReport) string {
	switch inv.Mechanism {
	case TFOMechanismNotReproduced:
		return "nothing to localise (no failure reproduced)"
	case TFOMechanismServerDisabled:
		return "nothing to localise (the server has TFO off)"
	}
	var reasons []string
	for _, t := range inv.Techniques {
		switch t.Name {
		case "syn-ttl-walk", "ack-ttl-test", "server-evidence", "pcap-race-timing":
		default:
			continue
		}
		if t.Status == TechniqueRan || t.Reason == "" {
			continue
		}
		reasons = append(reasons, t.Name+": "+t.Reason)
	}
	if len(reasons) == 0 {
		return "no technique isolated a hop"
	}
	return strings.Join(reasons, "; ")
}

func flowsText(inv *InvestigationReport) string {
	switch inv.FlowBehaviour {
	case "":
		for _, t := range inv.Techniques {
			if t.Name == "flow-stickiness" && t.Reason != "" {
				return "not tested: " + t.Reason
			}
		}
		return "not tested"
	case FlowSticky:
		if f := inv.FlowsAffected; f != nil {
			return fmt.Sprintf("flow-sticky (%.0f%% [%.0f-%.0f%%] of flows, %d of %d source ports)",
				f.Rate*100, f.Lower*100, f.Upper*100, f.Failures, f.Trials)
		}
	}
	return inv.FlowBehaviour
}

// hopRows renders the hop table: TTL, address, RTT, whether the TFO option
// and the SYN data survived to the hop (from the tfo-syn probe's quote) and
// a note.
func hopRows(hops []PathHop) []string {
	if len(hops) == 0 {
		return nil
	}
	sorted := append([]PathHop(nil), hops...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].TTL < sorted[j].TTL })
	addrW := len("Address")
	for _, h := range sorted {
		if l := len(h.Addr); l > addrW {
			addrW = l
		}
	}
	rows := []string{fmt.Sprintf("%-4s %-*s  %-9s  %-10s  %-9s  %s", "TTL", addrW, "Address", "RTT", "TFO-option", "SYN-data", "Note")}
	for _, h := range sorted {
		addr, rtt := h.Addr, "-"
		if addr == "" {
			addr = "*"
		}
		if h.RTTMs > 0 {
			rtt = fmt.Sprintf("%.2f ms", h.RTTMs)
		}
		opt, data := hopTFOColumns(h)
		note := h.Note
		if h.Destination && !strings.Contains(note, "destination") {
			note = strings.TrimSpace("destination " + note)
		}
		rows = append(rows, strings.TrimRight(fmt.Sprintf("%-4d %-*s  %-9s  %-10s  %-9s  %s", h.TTL, addrW, addr, rtt, opt, data, note), " "))
	}
	return rows
}

// hopTFOColumns reads the tfo-syn probe of a hop: "kept"/"stripped" when
// the quote held the options, "?" when the hop quoted only 8 bytes, "*"
// when it stayed silent, "-" at the destination (it answered instead of
// quoting).
func hopTFOColumns(h PathHop) (option, data string) {
	var p *HopProbe
	for i := range h.Probes {
		if h.Probes[i].Variant == "tfo-syn" {
			p = &h.Probes[i]
			break
		}
	}
	if p == nil {
		if h.Addr == "" && !h.Destination {
			return "*", "*"
		}
		return "", ""
	}
	switch p.Outcome {
	case "silent":
		return "*", "*"
	case "synack", "rst":
		return "-", "-"
	case "icmp":
	default:
		return "?", "?"
	}
	option, data = "?", "?"
	if p.FastOpenOption != nil {
		option = "stripped"
		if *p.FastOpenOption {
			option = "kept"
		}
	}
	if q := p.Quoted; q != nil && q.Options != nil && q.PayloadLen >= 0 {
		switch {
		case q.Options.FastOpen && q.Options.FastOpenCookieLen == 0 && q.PayloadLen == 0:
			data = "none(req)"
		default:
			data = fmt.Sprintf("%d B", q.PayloadLen)
		}
	}
	return option, data
}

// techniqueRows renders "name ...... status (reason)" with dot leaders.
func techniqueRows(ts []TechniqueResult) []string {
	if len(ts) == 0 {
		return nil
	}
	nameW := 0
	for _, t := range ts {
		if l := len(t.Name); l > nameW {
			nameW = l
		}
	}
	rows := make([]string, 0, len(ts))
	for _, t := range ts {
		dots := strings.Repeat(".", nameW-len(t.Name)+4)
		row := fmt.Sprintf("%s %s %s", t.Name, dots, t.Status)
		detail := t.Reason
		switch {
		case t.Status == TechniqueRan && t.Summary != "":
			detail = t.Summary

		case detail == "":
			detail = t.Summary
		}
		if detail != "" {
			row += " (" + detail + ")"
		}
		rows = append(rows, row)
	}
	return rows
}

func padLabel(label string) string {
	return "  " + label + strings.Repeat(" ", max(0, reportLabelWidth-2-len(label)))
}

// writeRow writes a labelled value, wrapping it under the value column.
func writeRow(b *strings.Builder, label, value string) {
	writeWrapped(b, padLabel(label), value, strings.Repeat(" ", reportLabelWidth))
}

// writeLines writes pre-formatted lines (tables) under one label, wrapping
// only lines that would overflow the report width.
func writeLines(b *strings.Builder, label string, lines []string) {
	for i, l := range lines {
		lab := ""
		if i == 0 {
			lab = label
		}
		writeWrapped(b, padLabel(lab), l, strings.Repeat(" ", reportLabelWidth+2))
	}
}

// writeWrapped writes first+text, word-wrapped to reportWidth, continuing
// on lines that start with indent.
func writeWrapped(b *strings.Builder, first, text, indent string) {
	for i, line := range wrapWords(text, reportWidth-len(first), reportWidth-len(indent)) {
		switch {
		case i == 0:
			b.WriteString(first)

		default:
			b.WriteString(indent)
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
}

// wrapWords splits text into lines of at most firstWidth (then width)
// characters at spaces; a word longer than the width gets its own line.
func wrapWords(text string, firstWidth, width int) []string {
	firstWidth = max(firstWidth, 20)
	width = max(width, 20)
	if len(text) <= firstWidth {
		return []string{text}
	}
	words := strings.Fields(text)
	var lines []string
	var cur strings.Builder
	limit := firstWidth
	for _, w := range words {
		if cur.Len() > 0 && cur.Len()+1+len(w) > limit {
			lines = append(lines, cur.String())
			cur.Reset()
			limit = width
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
		}
		cur.WriteString(w)
	}
	if cur.Len() > 0 || len(lines) == 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

// FormatRatePercent renders a rate estimate as "50% [37.7-62.3%] (30/60)"
// for one-line summaries (verdicts, findings).
func FormatRatePercent(r RateEstimate) string {
	if r.Trials == 0 {
		return "n/a (0 trials)"
	}
	return fmt.Sprintf("%.0f%% [%.1f-%.1f%%] (%d/%d)", math.Round(r.Rate*100), r.Lower*100, r.Upper*100, r.Failures, r.Trials)
}
