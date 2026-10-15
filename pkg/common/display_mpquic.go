package common

import (
	"fmt"
	"strconv"
	"strings"
)

// DisplayMPQUICResults creates the MP-QUIC tables: "MP-QUIC TEST RESULTS"
// (per leg, like QUIC) and "MP-QUIC PATHS" (per path and leg), followed by
// the run's settings and caveats.
func DisplayMPQUICResults(results []TestResult) {
	if len(results) == 0 {
		return
	}
	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}
	colHeaders, cols, anyDown := directionColumns(resultsBySize)
	headers := append([]string{"Metric"}, colHeaders...)

	rows := quicMetricRows(cols)
	showCongestion := hasCongestionInfo(cols)
	if showCongestion {
		rows = append(rows, congestionRow(cols))
	}
	if anyColumn(cols, func(r TestResult) bool { return r.MPQUIC != nil }) {
		rows = append(rows, TableRow{Metric: "Paths", Data: columnCells(cols, mpquicPathsCell)})
	}

	DisplayTable("MP-QUIC TEST RESULTS", headers, rows)
	printDirectionNotes(cols, anyDown)
	if showCongestion {
		printCongestionNotes(cols, anyDown, "MP-QUIC")
	}
	printECNAndDSCP(results)

	withWindow := mpquicHasWindow(cols)
	if pathRows := mpquicPathRows(cols, anyDown, withWindow); len(pathRows) > 0 {
		fmt.Println()
		DisplayTable("MP-QUIC PATHS", mpquicPathHeadersFor(withWindow), pathRows)
	}
	for _, line := range mpquicNotes(cols) {
		fmt.Println(line)
	}
}

// mpquicPathHeaders are the "MP-QUIC PATHS" columns. "Sent" and "Recv" are
// the leg's sender and receiver: the client and server on Up, the server
// and client on Down.
var mpquicPathHeaders = []string{"Leg", "Path", "Local → Remote", "Mbps", "Share", "Pkts Sent", "Pkts Recv", "Declared Lost", "Real Lost", "SRTT (ms)"}

// mpquicWindowHeaders show a leg sender's final and peak congestion windows.
var mpquicWindowHeaders = []string{"Cwnd End/Peak", "In Flight End/Peak"}

// mpquicPathHeadersFor includes congestion-window columns only when at
// least one path reports a window.
func mpquicPathHeadersFor(withWindow bool) []string {
	if !withWindow {
		return mpquicPathHeaders
	}
	return append(append([]string(nil), mpquicPathHeaders...), mpquicWindowHeaders...)
}

// mpquicPathHasWindow reports whether the leg's sender reported a
// congestion window for the path. A window is never zero once known, so
// zero means not reported; bytes in flight can legitimately be zero.
func mpquicPathHasWindow(p MPQUICPath) bool {
	return p.CwndBytes > 0 || p.PeakCwndBytes > 0
}

// mpquicHasWindow reports whether any path of any leg has a window.
func mpquicHasWindow(cols []resultColumn) bool {
	return anyColumn(cols, func(r TestResult) bool {
		if r.MPQUIC == nil {
			return false
		}
		for _, p := range r.MPQUIC.Paths {
			if mpquicPathHasWindow(p) {
				return true
			}
		}
		return false
	})
}

// mpquicWindowCells renders a path's "Cwnd End/Peak" and "In Flight
// End/Peak" cells: "-" for both when the sender reported no window for it.
func mpquicWindowCells(p MPQUICPath) []string {
	if !mpquicPathHasWindow(p) {
		return []string{"-", "-"}
	}
	pair := func(end, peak uint64) string {
		return FormatBytes(int64(end)) + " / " + FormatBytes(int64(peak))
	}
	return []string{pair(p.CwndBytes, p.PeakCwndBytes), pair(p.BytesInFlight, p.PeakBytesInFlight)}
}

// mpquicPathCarried reports whether a path carried the leg's traffic, by
// the client's own socket bytes (what Mbps and SharePct are computed from):
// sent on an upload, received on a download.
func mpquicPathCarried(p MPQUICPath, dir Direction) bool {
	if dir == DirectionDownload {
		return p.BytesReceived > 0
	}
	return p.BytesSent > 0
}

// mpquicPathsCell renders a leg's "Paths" cell: "<paths that carried
// traffic>/<paths>", or "1 (single-path)" when multipath was not
// negotiated (the connection then ran as plain QUIC).
func mpquicPathsCell(c resultColumn) string {
	info := c.R.MPQUIC
	switch {
	case info == nil:
		return "-"
	case !info.Negotiated:
		return "1 (single-path)"
	}
	active := 0
	for _, p := range info.Paths {
		if mpquicPathCarried(p, c.Dir) {
			active++
		}
	}
	return fmt.Sprintf("%d/%d", active, len(info.Paths))
}

// mpquicPathRows builds one "MP-QUIC PATHS" row per leg and path. The far
// end's figures (the server's received packets on Up; its sent packets,
// declared loss, RTT and window on Down) and the real loss are "-" when
// the server's counters could not be matched to the path (NAT, or no
// report). withWindow adds the congestion-window columns.
func mpquicPathRows(cols []resultColumn, anyDown, withWindow bool) []TableRow {
	var rows []TableRow
	for _, c := range cols {
		if c.R == nil || c.R.MPQUIC == nil {
			continue
		}
		leg := congestionColumnLabel(c, anyDown)
		if !anyDown {
			leg += " Up"
		}
		down := c.Dir == DirectionDownload
		for _, p := range c.R.MPQUIC.Paths {
			sent := strconv.FormatUint(p.PacketsSent, 10)
			recv := strconv.FormatUint(p.PacketsReceived, 10)
			declared := strconv.FormatUint(p.DeclaredLost, 10)
			srtt := getDurationOrDash(p.SRTTMs)
			realLost := "-"
			switch {
			case p.PeerMatched:
				realLost = strconv.FormatInt(p.RealLost, 10)

			case down:

				sent, declared, srtt = "-", "-", "-"

			default:
				recv = "-"
			}
			data := []string{
				strconv.FormatUint(uint64(p.ID), 10),
				p.Local + " → " + p.Remote,
				getMbpsOrZero(p.Mbps),
				fmt.Sprintf("%.1f%%", p.SharePct),
				sent, recv, declared, realLost, srtt,
			}
			if withWindow {
				data = append(data, mpquicWindowCells(p)...)
			}
			rows = append(rows, TableRow{Metric: leg, Data: data})
		}
	}
	return rows
}

// getMbpsOrZero renders a per-path rate; unlike the throughput rows a path
// that carried nothing reads "0.0", which is the finding, not a gap.
func getMbpsOrZero(v float64) string {
	return fmt.Sprintf("%.1f", v)
}

// mpquicSkewMinDeclared and mpquicSkewRatio detect declared loss far above
// observed loss. Reordering or an RTT change can trigger spurious loss.
const (
	mpquicSkewMinDeclared = 20
	mpquicSkewRatio       = 10
)

// mpquicRTTSkew reports whether a matched path's declared loss is far
// above its real loss (the RTT-skew signature).
func mpquicRTTSkew(p MPQUICPath) bool {
	return p.PeerMatched && p.DeclaredLost >= mpquicSkewMinDeclared &&
		p.DeclaredLost > uint64(mpquicSkewRatio*max(p.RealLost, 1))
}

// mpquicNotes are the lines printed under the MP-QUIC tables: the run's
// settings, each distinct degradation note, the RTT-skew explanation when
// a path shows it, and what the per-path rates count.
func mpquicNotes(cols []resultColumn) []string {
	var lines []string
	var settings *MPQUICInfo
	var notes []string
	seenNote := map[string]bool{}
	skew := false
	for _, c := range cols {
		if c.R == nil || c.R.MPQUIC == nil {
			continue
		}
		info := c.R.MPQUIC
		if settings == nil {
			settings = info
		}
		if info.Note != "" && !seenNote[info.Note] {
			seenNote[info.Note] = true
			notes = append(notes, info.Note)
		}
		for _, p := range info.Paths {
			skew = skew || mpquicRTTSkew(p)
		}
	}
	if settings == nil {
		return nil
	}

	negotiated := "multipath not negotiated"
	if settings.Negotiated {
		negotiated = "multipath negotiated"
	}
	parts := []string{}
	if settings.Scheduler != "" {
		parts = append(parts, settings.Scheduler+" scheduler")
	}
	parts = append(parts, negotiated)
	if settings.MaxPaths > 0 {
		parts = append(parts, fmt.Sprintf("max %d paths", settings.MaxPaths))
	}
	line := "MP-QUIC: " + strings.Join(parts, ", ")
	if len(settings.LocalAddrs) > 0 {
		line += "; local addresses " + strings.Join(settings.LocalAddrs, ", ")
	}
	lines = append(lines, line)
	for _, n := range notes {
		lines = append(lines, "MP-QUIC note: "+n)
	}
	if skew {
		lines = append(lines, "Declared losses far above real loss are packets the sender's QUIC stack declared lost although they arrived (spurious loss detection on the path), not network loss")
	}
	if anyColumn(cols, func(r TestResult) bool { return r.MPQUIC != nil && len(r.MPQUIC.Paths) > 0 }) {
		lines = append(lines, "Per-path rates count UDP payload bytes (QUIC headers, retransmissions and ACKs included), so they sum to slightly more than the goodput")
	}
	if mpquicHasWindow(cols) {
		lines = append(lines, "Cwnd and In Flight are the leg sender's congestion window and unacknowledged bytes on the path (the client on Up, the server on Down): at the leg's end, then the peak during it")
	}
	return lines
}

// MPQUICPathLines renders the MP-QUIC per-path report of results (one
// size, one address) as plain text lines for the interactive UI, which
// cannot use the console tables: one line per leg and path, then the same
// notes as under the console tables. Nil when no result carries MP-QUIC
// information.
func MPQUICPathLines(results []TestResult) []string {
	resultsBySize := make(map[TestSize]TestResult)
	for _, r := range results {
		if r.Type == MPQUICTest {
			resultsBySize[r.Size] = r
		}
	}
	if len(resultsBySize) == 0 {
		return nil
	}
	_, cols, anyDown := directionColumns(resultsBySize)
	var lines []string
	for _, c := range cols {
		if c.R == nil || c.R.MPQUIC == nil {
			continue
		}
		label := congestionColumnLabel(c, anyDown)
		if !anyDown {
			label += " Up"
		}
		lines = append(lines, fmt.Sprintf("%s: paths %s", label, mpquicPathsCell(c)))
		for _, p := range c.R.MPQUIC.Paths {
			lines = append(lines, "  "+mpquicPathLine(p, c.Dir))
		}
	}
	return append(lines, mpquicNotes(cols)...)
}

// mpquicPathLine is one path of one leg as a sentence-like line: rate and
// share, loss (declared, and real when the server's counters matched),
// SRTT, and the congestion window when the sender reported one.
func mpquicPathLine(p MPQUICPath, dir Direction) string {
	parts := []string{
		fmt.Sprintf("path %d %s → %s: %s Mbps (%.1f%%)", p.ID, p.Local, p.Remote, getMbpsOrZero(p.Mbps), p.SharePct),
	}
	serverSends := dir == DirectionDownload
	switch {
	case p.PeerMatched:
		parts = append(parts, fmt.Sprintf("lost declared %d, real %d", p.DeclaredLost, p.RealLost))
	case serverSends:

		parts = append(parts, "server counters not matched (NAT?)")
	default:
		parts = append(parts, fmt.Sprintf("lost declared %d, real -", p.DeclaredLost))
	}
	if p.SRTTMs > 0 {
		parts = append(parts, "SRTT "+getDurationOrDash(p.SRTTMs)+" ms")
	}
	if mpquicPathHasWindow(p) {
		w := mpquicWindowCells(p)
		parts = append(parts, "cwnd "+w[0], "in flight "+w[1])
	}
	return strings.Join(parts, ", ")
}

// printEnhancedMPQUICResults is the enhanced view of the MP-QUIC test: the
// standard tables, then each path's bring-up time, RTT variance and bytes,
// the server's raw per-tuple counters, and the interval summaries.
func printEnhancedMPQUICResults(results []TestResult) {
	printEnhancedBanner("ENHANCED MP-QUIC TEST RESULTS")
	DisplayMPQUICResults(results)

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}
	_, cols, anyDown := directionColumns(resultsBySize)
	if rows := mpquicPathDetailRows(cols, anyDown); len(rows) > 0 {
		fmt.Println()
		DisplayTable("MP-QUIC PATH DETAILS", []string{"Leg", "Path", "Up (ms)", "RTTVar (ms)", "Bytes Sent", "Bytes Recv", "Peer Matched"}, rows)
	}
	withWindow := mpquicServerFlowsHaveWindow(cols)
	if rows := mpquicServerFlowRows(cols, anyDown, withWindow); len(rows) > 0 {
		headers := []string{"Leg", "Server Local → Client", "Tx Pkts", "Tx Bytes", "Rx Pkts", "Rx Bytes", "Path", "Declared Lost", "SRTT (ms)"}
		if withWindow {
			headers = append(headers, mpquicWindowHeaders...)
		}
		fmt.Println()
		DisplayTable("MP-QUIC SERVER FLOWS", headers, rows)
	}

	up, down, failed := splitDirections(results)
	bidir := len(down) > 0 || len(failed) > 0
	upSuffix, downSuffix := directionSuffixes(bidir)
	printIntervalMetricsSummary("MP-QUIC", up, upSuffix)
	if bidir {
		printIntervalMetricsSummary("MP-QUIC", down, downSuffix)
		printDownloadFailures(failed)
	}
}

// mpquicPathDetailRows are the enhanced per-path extras.
func mpquicPathDetailRows(cols []resultColumn, anyDown bool) []TableRow {
	var rows []TableRow
	for _, c := range cols {
		if c.R == nil || c.R.MPQUIC == nil {
			continue
		}
		leg := congestionColumnLabel(c, anyDown)
		for _, p := range c.R.MPQUIC.Paths {
			matched := "no"
			if p.PeerMatched {
				matched = "yes"
			}
			rows = append(rows, TableRow{Metric: leg, Data: []string{
				strconv.FormatUint(uint64(p.ID), 10),
				getLatencyOrDash(p.UpMs),
				getDurationOrDash(p.RTTVarMs),
				getBytesOrDash(int64(p.BytesSent)),
				getBytesOrDash(int64(p.BytesReceived)),
				matched,
			}})
		}
	}
	return rows
}

// mpquicServerFlowsHaveWindow reports whether the server reported a
// congestion window for any of its flows on a leg it sent (Down).
func mpquicServerFlowsHaveWindow(cols []resultColumn) bool {
	for _, c := range cols {
		if c.R == nil || c.R.MPQUIC == nil || c.Dir != DirectionDownload {
			continue
		}
		for _, f := range c.R.MPQUIC.ServerFlows {
			if f.CwndBytes > 0 || f.PeakCwndBytes > 0 {
				return true
			}
		}
	}
	return false
}

// mpquicServerFlowRows lists the server's own per-tuple counters per leg,
// which are all there is when NAT kept them from matching a path.
// withWindow adds the server's congestion-window columns.
func mpquicServerFlowRows(cols []resultColumn, anyDown, withWindow bool) []TableRow {
	var rows []TableRow
	for _, c := range cols {
		if c.R == nil || c.R.MPQUIC == nil {
			continue
		}
		leg := congestionColumnLabel(c, anyDown)
		for _, f := range c.R.MPQUIC.ServerFlows {
			path := "-"
			if f.PathID != nil {
				path = strconv.FormatUint(uint64(*f.PathID), 10)
			}
			data := []string{
				f.Local + " → " + f.Remote,
				strconv.FormatUint(f.TxPackets, 10),
				getBytesOrDash(int64(f.TxBytes)),
				strconv.FormatUint(f.RxPackets, 10),
				getBytesOrDash(int64(f.RxBytes)),
				path,
				strconv.FormatUint(f.DeclaredLost, 10),
				getDurationOrDash(f.SRTTMs),
			}
			if withWindow {
				// The columns are the leg sender's (see the note), so an
				// Up leg, where the server only receives, shows "-" even
				// if a server sent its receiver-side samples.
				var w MPQUICPath
				if c.Dir == DirectionDownload {
					w = MPQUICPath{
						CwndBytes: f.CwndBytes, PeakCwndBytes: f.PeakCwndBytes,
						BytesInFlight: f.BytesInFlight, PeakBytesInFlight: f.PeakBytesInFlight,
					}
				}
				data = append(data, mpquicWindowCells(w)...)
			}
			rows = append(rows, TableRow{Metric: leg, Data: data})
		}
	}
	return rows
}
