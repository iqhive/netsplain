package common

import (
	"fmt"
	"strconv"
	"strings"
)

// This file renders the MP-QUIC (multipath QUIC) test: the QUIC table's
// rows plus congestion control and a path count, then one row per path and
// leg (where each leg's bytes went, and declared versus real loss), then
// the notes a reader needs to interpret those figures.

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

	if pathRows := mpquicPathRows(cols, anyDown); len(pathRows) > 0 {
		fmt.Println()
		DisplayTable("MP-QUIC PATHS", mpquicPathHeaders, pathRows)
	}
	for _, line := range mpquicNotes(cols) {
		fmt.Println(line)
	}
}

// mpquicPathHeaders are the "MP-QUIC PATHS" columns. "Sent" and "Recv" are
// the leg's sender and receiver: the client and server on Up, the server
// and client on Down.
var mpquicPathHeaders = []string{"Leg", "Path", "Local → Remote", "Mbps", "Share", "Pkts Sent", "Pkts Recv", "Declared Lost", "Real Lost", "SRTT (ms)"}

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
// declared loss and RTT on Down) and the real loss are "-" when the
// server's counters could not be matched to the path (NAT, or no report).
func mpquicPathRows(cols []resultColumn, anyDown bool) []TableRow {
	var rows []TableRow
	for _, c := range cols {
		if c.R == nil || c.R.MPQUIC == nil {
			continue
		}
		leg := congestionColumnLabel(c, anyDown)
		if !anyDown {
			// A one-way run still has a direction; say it.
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
				// The sender is the server: its counters and controller
				// figures are exactly what could not be matched.
				sent, declared, srtt = "-", "-", "-"

			default:
				recv = "-"
			}
			rows = append(rows, TableRow{
				Metric: leg,
				Data: []string{
					strconv.FormatUint(uint64(p.ID), 10),
					p.Local + " → " + p.Remote,
					getMbpsOrZero(p.Mbps),
					fmt.Sprintf("%.1f%%", p.SharePct),
					sent, recv, declared, realLost, srtt,
				},
			})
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
	return lines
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
	if rows := mpquicServerFlowRows(cols, anyDown); len(rows) > 0 {
		fmt.Println()
		DisplayTable("MP-QUIC SERVER FLOWS", []string{"Leg", "Server Local → Client", "Tx Pkts", "Tx Bytes", "Rx Pkts", "Rx Bytes", "Path", "Declared Lost", "SRTT (ms)"}, rows)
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

// mpquicServerFlowRows lists the server's own per-tuple counters per leg,
// which are all there is when NAT kept them from matching a path.
func mpquicServerFlowRows(cols []resultColumn, anyDown bool) []TableRow {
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
			rows = append(rows, TableRow{Metric: leg, Data: []string{
				f.Local + " → " + f.Remote,
				strconv.FormatUint(f.TxPackets, 10),
				getBytesOrDash(int64(f.TxBytes)),
				strconv.FormatUint(f.RxPackets, 10),
				getBytesOrDash(int64(f.RxBytes)),
				path,
				strconv.FormatUint(f.DeclaredLost, 10),
				getDurationOrDash(f.SRTTMs),
			}})
		}
	}
	return rows
}
