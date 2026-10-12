package common

import (
	"fmt"
	"strings"
)

// congestionRowMetric is the row label in every table that shows it.
const congestionRowMetric = "Congestion Control"

// hasCongestionInfo reports whether any column has a congestion control
// value; the row and its notes are left out entirely otherwise.
func hasCongestionInfo(cols []resultColumn) bool {
	return anyColumn(cols, func(r TestResult) bool { return r.CongestionControl != nil })
}

// congestionRow is the "Congestion Control" row of a per-size table: each
// leg's sender, "-" for a leg without a value and "failed" for a failed
// download column.
func congestionRow(cols []resultColumn) TableRow {
	return TableRow{
		Metric: congestionRowMetric,
		Data:   columnCells(cols, func(c resultColumn) string { return c.R.CongestionControl.Cell() }),
	}
}

// congestionColumnLabel names a column in the notes ("Large Up"; just
// "Large" in a one-way table), without the payload size the header carries.
func congestionColumnLabel(c resultColumn, anyDown bool) string {
	if !anyDown {
		return sizeLabel(c.Size)
	}
	return sizeLabel(c.Size) + " " + directionWord(c.Dir)
}

// congestionMarked reports whether Cell renders a "?" for cc: an algorithm
// that was not read from the sender (a host default or an inference).
func congestionMarked(cc *CongestionControl) bool {
	return cc != nil && cc.Algorithm != "" && (cc.Source == CCSourceSystemDefault || cc.Source == CCSourceInferred)
}

// congestionNotes builds the footnote lines under a table whose
// "Congestion Control" row was printed. library names the transport for
// the library line ("QUIC", "MP-QUIC"; empty for TCP tables, whose values
// come from sockets). The first line says whose sender each column is; the
// rest, indented, explain "?" cells, "mixed" legs, unknown values and the
// QUIC library's fixed controller, each only when a cell needs it.
func congestionNotes(cols []resultColumn, anyDown bool, library string) []string {
	var items []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			items = append(items, "  "+s)
		}
	}

	// "?" legend: why the value was not read from the sender. A host
	// default (darwin's sysctls) and an inference (Windows' OS build, a
	// QUIC download from a server that did not report) read differently.
	var defaults, inferred []string
	appendUnique := func(list []string, s string) []string {
		for _, x := range list {
			if x == s {
				return list
			}
		}
		return append(list, s)
	}
	for _, c := range cols {
		if c.R == nil || !congestionMarked(c.R.CongestionControl) {
			continue
		}
		cc := c.R.CongestionControl
		switch {
		case cc.Source == CCSourceSystemDefault:
			defaults = appendUnique(defaults, cc.Detail)

		default:
			inferred = appendUnique(inferred, cc.Detail)
		}
	}
	var legend []string
	if len(defaults) > 0 {
		legend = append(legend, "host default, no per-socket query on this platform"+parenthesised(defaults))
	}
	if len(inferred) > 0 {
		legend = append(legend, "inferred, not read from the sender"+parenthesised(inferred))
	}
	if len(legend) > 0 {
		add("? = " + strings.Join(legend, "; "))
	}

	for _, c := range cols {
		if c.R == nil || c.R.CongestionControl == nil {
			continue
		}
		cc := c.R.CongestionControl
		switch {
		case cc.Algorithm == "mixed":
			add(fmt.Sprintf("mixed: %s %s", congestionColumnLabel(c, anyDown), cc.Detail))
		case cc.Algorithm == "" && cc.Detail == DetailOlderServer:
			add("unknown (old " + string(cc.Side) + "): the " + string(cc.Side) + " predates congestion reporting")
		case cc.Algorithm == "" && cc.Detail != "":
			add(fmt.Sprintf("unknown (%s): %s", cc.Side, cc.Detail))
		}
	}

	if library != "" {
		if line := congestionLibraryNote(cols, library); line != "" {
			add(line)
		}
	}

	header := "Congestion control: the client's sender (upload only)"
	if anyDown {
		header = "Congestion control: Up = client's sender, Down = server's"
	}
	return append([]string{header}, items...)
}

// congestionLibraryNote names the QUIC library controller behind the
// library-sourced cells once ("QUIC: newreno, fixed by quic-go v0.62.0"),
// or per side when the two ends run different library versions.
func congestionLibraryNote(cols []resultColumn, library string) string {
	type entry struct{ side, text string }
	var entries []entry
	seen := map[string]bool{}
	for _, c := range cols {
		if c.R == nil || c.R.CongestionControl == nil || c.R.CongestionControl.Source != CCSourceLibrary {
			continue
		}
		cc := c.R.CongestionControl
		text := cc.Algorithm
		if cc.Detail != "" {
			text += ", fixed by " + cc.Detail
		}
		key := string(cc.Side) + "|" + text
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, entry{string(cc.Side), text})
	}
	if len(entries) == 0 {
		return ""
	}
	same := true
	for _, e := range entries[1:] {
		same = same && e.text == entries[0].text
	}
	if same {
		return library + ": " + entries[0].text
	}
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		parts = append(parts, e.side+" "+e.text)
	}
	return library + ": " + strings.Join(parts, "; ")
}

// parenthesised renders the non-empty details as " (a; b)", or "".
func parenthesised(details []string) string {
	var nonEmpty []string
	for _, d := range details {
		if d != "" {
			nonEmpty = append(nonEmpty, d)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	return " (" + strings.Join(nonEmpty, "; ") + ")"
}

// printCongestionNotes prints congestionNotes under a table; it is called
// after printDirectionNotes and only when the row was printed.
func printCongestionNotes(cols []resultColumn, anyDown bool, library string) {
	if !hasCongestionInfo(cols) {
		return
	}
	for _, line := range congestionNotes(cols, anyDown, library) {
		fmt.Println(line)
	}
}

// bufferbloatCongestionRow shows each load sender's congestion control:
// server for downlink, client for uplink. ok is false when neither phase
// reports one, including self-paced UDP load.
func bufferbloatCongestionRow(r TestResult) (row TableRow, ok bool) {
	if r.BBCongestionUplink == nil && r.BBCongestionDownlink == nil {
		return TableRow{}, false
	}
	return TableRow{
		Metric: "Load Congestion Control",
		Data:   []string{"-", r.BBCongestionDownlink.Cell(), r.BBCongestionUplink.Cell()},
	}, true
}
