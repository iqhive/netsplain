package common

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// EnhancedDisplay provides detailed display of all collected metrics
func PrintEnhancedResults(grouped GroupedResults) {
	fmt.Println("┌────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                        ENHANCED DETAILED RESULTS                                               │")
	fmt.Println("└────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")
	fmt.Println()

	displayPerAddress(grouped.TCPResults, printEnhancedTCPResults)
	displayPerAddress(grouped.TCPFastOpenResults, func(r []TestResult) { printEnhancedTCPResultsTitled("ENHANCED TCP FAST OPEN TEST RESULTS", r) })
	displayPerAddress(grouped.TLSFastOpenResults, func(r []TestResult) { printEnhancedTCPResultsTitled("ENHANCED TLS FAST OPEN TEST RESULTS", r) })
	displayPerAddress(grouped.UDPResults, printEnhancedUDPResults)
	displayPerAddress(grouped.QUICResults, printEnhancedQUICResults)
	displayPerAddress(grouped.MPQUICResults, printEnhancedMPQUICResults)
	displayPerAddress(grouped.DNSResults, printEnhancedDNSResults)
	displayPerAddress(grouped.HTTPResults, printEnhancedHTTPResults)
	displayPerAddress(grouped.QoSResults, printEnhancedQoSResults)

	displayPerAddress(grouped.BufferbloatResults, DisplayBufferbloatResults)
	displayPerAddress(grouped.MTUResults, DisplayMTUResults)
	displayPerAddress(grouped.MSSClampResults, DisplayMSSClampResults)
}

func printEnhancedTCPResults(results []TestResult) {
	printEnhancedTCPResultsTitled("ENHANCED TCP TEST RESULTS", results)
}

// printEnhancedTCPResultsTitled renders the enhanced TCP sections under the
// given banner title; shared by the TCP, TCP Fast Open and TLS Fast Open
// groups.
func printEnhancedTCPResultsTitled(title string, results []TestResult) {
	printEnhancedBanner(title)

	displayTCPResultsTitled(strings.TrimPrefix(title, "ENHANCED "), results)

	up, down, failed := splitDirections(results)
	bidir := len(down) > 0 || len(failed) > 0
	upSuffix, downSuffix := directionSuffixes(bidir)
	printEnhancedTCPBlocks(up, upSuffix)
	if bidir {
		printEnhancedTCPBlocks(down, downSuffix)
		printDownloadFailures(failed)
	}
	printFastOpenStreams(results)
}

// printFastOpenStreams lists the per-stream TCP Fast Open diagnostics of a
// result group (the enhanced view only; nothing is printed when no stream
// dialled with TFO): what the kernel said about the SYN data, how soon the
// server answered, and the upload's loss figures the stall rule reads.
func printFastOpenStreams(results []TestResult) {
	headers := []string{"Stream", "SYN data", "Ready (ms)", "Early", "Retrans (%)", "RTOs", "cwnd/ssthresh", "Upload (Mbps)", "Verdict"}
	var rows []TableRow
	for _, size := range []TestSize{SmallTest, MediumTest, LargeTest} {
		for _, r := range results {
			if r.Size != size {
				continue
			}
			for _, d := range r.TCPStreams {
				if !d.FastOpenAttempted {
					continue
				}
				rows = append(rows, TableRow{Metric: fmt.Sprintf("%s #%d", sizeLabel(size), d.Stream), Data: fastOpenStreamCells(d)})
			}
		}
	}
	if len(rows) == 0 {
		return
	}
	fmt.Println()
	DisplayTable("TCP FAST OPEN STREAMS (UPLOAD)", headers, rows)
}

// fastOpenStreamCells renders one stream's row of printFastOpenStreams.
func fastOpenStreamCells(d TCPStreamDiag) []string {
	syn := "n/a"
	if d.SYNData != nil {
		syn = "no"
		switch {
		case *d.SYNData:
			syn = fmt.Sprintf("yes (%dB)", d.SYNBytes)
			if d.SYNBytes == 0 {
				syn = "yes"
			}

		case d.FastOpenClientFail != FastOpenFailNone:
			syn = "no (" + d.FastOpenClientFail.String() + ")"
		}
	}
	early := "-"
	if d.EarlyResponse {
		early = "yes"
	}
	retrans, rtos, cwnd := "-", "-", "-"
	if k := d.Kernel; k != nil {
		retrans = fmt.Sprintf("%.1f", 100*k.RetransRatio())
		if k.NoByteCounts {
			retrans = "?"
		}
		rtos = strconv.Itoa(int(k.TotalRTO))
		if k.NoRTOCounts {
			rtos = "?"
		}

		ssthresh := "-"
		if k.SndSSThresh > 0 && k.SndSSThresh < 0x7fffffff {
			ssthresh = strconv.Itoa(int(k.SndSSThresh))
		}
		cwnd = fmt.Sprintf("%d/%s", k.SndCwnd, ssthresh)
	}
	verdict := "ok"
	if d.Stalled {
		verdict = "STALLED"
		if d.StallReason != "" {
			verdict += ": " + d.StallReason
		}
	}
	return []string{syn, getTTFBOrDash(d.ReadyMs), early, retrans, rtos, cwnd, getValueOrDash(d.UploadMbps), verdict}
}

// directionSuffixes returns the section-title suffixes for the upload and
// download blocks of the enhanced view. A one-way run has nothing to tell
// apart, so its titles stay exactly as they always were; a run whose
// downloads all failed is still bidirectional and is labelled as such.
func directionSuffixes(bidir bool) (upSuffix, downSuffix string) {
	if !bidir {
		return "", ""
	}
	return " (UPLOAD)", " (DOWNLOAD)"
}

// printEnhancedTCPBlocks prints the throughput, retransmission, timing and
// interval sections for one leg. The retransmission Method column comes
// from the leg's own results, so the download block names the server's
// TCP_INFO source.
func printEnhancedTCPBlocks(resultsBySize map[TestSize]TestResult, suffix string) {
	printBasicThroughputTable("TCP", resultsBySize, suffix)

	fmt.Println("\n┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	enhancedBoxTitle(40, 46, "TCP RETRANSMISSION ANALYSIS", suffix)
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┬──────────────────────────┤")
	fmt.Println("│ Metric                   │   Small (1KB)    │  Medium (64KB)   │  Large (1MB)     │        Method            │")
	fmt.Println("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┼──────────────────────────┤")

	printTCPRetransmitRow("Total Retransmissions", resultsBySize)
	printTCPRetransmitRow("Fast Retransmissions", resultsBySize)
	printTCPRetransmitRow("Timeout Retransmissions", resultsBySize)
	printTCPRetransmitRow("RTO Timeouts", resultsBySize)
	printTCPRetransmitRow("RTO Recoveries", resultsBySize)

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┴──────────────────────────┘")

	fmt.Println("\n┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	enhancedBoxTitle(42, 46, "CONNECTION TIMING DETAILS", suffix)
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┬──────────────────────────┤")
	fmt.Println("│ Metric                   │   Small (1KB)    │  Medium (64KB)   │  Large (1MB)     │        Notes             │")
	fmt.Println("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┼──────────────────────────┤")

	printTimingRow("TCP Connect Time (ms)", resultsBySize, func(r TestResult) float64 { return r.TCPConnectTime })
	printTimingRow("Time to First Byte (ms)", resultsBySize, func(r TestResult) float64 { return r.TimeToFirstByte })
	printTimingRow("TLS Handshake Time (ms)", resultsBySize, func(r TestResult) float64 { return r.TLSHandshakeTime })

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┴──────────────────────────┘")

	printIntervalMetricsSummary("TCP", resultsBySize, suffix)
}

func printEnhancedUDPResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                      ENHANCED UDP TEST RESULTS                                                  │")
	fmt.Println("└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")

	DisplayUDPResults(results)

	up, down, failed := splitDirections(results)
	bidir := len(down) > 0 || len(failed) > 0
	upSuffix, downSuffix := directionSuffixes(bidir)
	printIntervalMetricsSummary("UDP", up, upSuffix)
	if bidir {
		printIntervalMetricsSummary("UDP", down, downSuffix)
		printDownloadFailures(failed)
	}
}

func printEnhancedQUICResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                     ENHANCED QUIC TEST RESULTS                                                  │")
	fmt.Println("└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")

	DisplayQUICResults(results)

	up, down, failed := splitDirections(results)
	bidir := len(down) > 0 || len(failed) > 0
	upSuffix, downSuffix := directionSuffixes(bidir)
	printIntervalMetricsSummary("QUIC", up, upSuffix)
	if bidir {
		printIntervalMetricsSummary("QUIC", down, downSuffix)
		printDownloadFailures(failed)
	}
}

// enhancedBoxTitle prints a title and optional direction suffix using the
// caller's left and right padding. The suffix consumes right padding so
// the title row keeps the same width with or without a direction label.
func enhancedBoxTitle(left, right int, title, suffix string) {
	pad := right - len([]rune(suffix))
	if pad < 0 {
		pad = 0
	}
	fmt.Println("│" + strings.Repeat(" ", left) + title + suffix + strings.Repeat(" ", pad) + "│")
}

func printEnhancedDNSResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                      ENHANCED DNS TEST RESULTS                                                  │")
	fmt.Println("└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")

	if len(results) > 0 {
		result := results[0]

		fmt.Println("┌──────────────────────────┬──────────────────────────────────────────────────────────────────────────────────────┐")
		fmt.Println("│ Metric                   │                                    Value                                             │")
		fmt.Println("├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────┤")

		printSimpleTableRow("Queries Sent", fmt.Sprintf("%d", result.PacketsSent))
		printSimpleTableRow("Successful Queries", fmt.Sprintf("%d", result.PacketsReceived))
		printSimpleTableRow("Failed Queries", fmt.Sprintf("%d", result.PacketsSent-result.PacketsReceived))

		if result.PacketLoss > 0 {
			printSimpleTableRow("Failure Rate (%)", fmt.Sprintf("%.2f", result.PacketLoss))
		}

		if result.MeanLatency > 0 {
			printSimpleTableRow("Min Response Time (ms)", fmt.Sprintf("%.2f", result.MinLatency))
			printSimpleTableRow("Mean Response Time (ms)", fmt.Sprintf("%.2f", result.MeanLatency))
			printSimpleTableRow("Median Response Time (ms)", fmt.Sprintf("%.2f", result.MedianLatency))
			printSimpleTableRow("Max Response Time (ms)", fmt.Sprintf("%.2f", result.MaxLatency))
		}

		if result.MeanJitter > 0 {
			printSimpleTableRow("Mean Jitter (ms)", fmt.Sprintf("%.2f", result.MeanJitter))
			printSimpleTableRow("Median Jitter (ms)", fmt.Sprintf("%.2f", result.MedianJitter))
			if result.JitterP95 > 0 {
				printSimpleTableRow("95th Percentile Jitter (ms)", fmt.Sprintf("%.2f", result.JitterP95))
			}
			if result.JitterP99 > 0 {
				printSimpleTableRow("99th Percentile Jitter (ms)", fmt.Sprintf("%.2f", result.JitterP99))
			}
		}

		fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────────────┘")
	}
}

func printEnhancedHTTPResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                     ENHANCED HTTP TEST RESULTS                                                  │")
	fmt.Println("└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")

	DisplayHTTPResults(results)

	if len(results) > 0 {
		result := results[0]

		fmt.Println("┌──────────────────────────┬──────────────────────────────────────────────────────────────────────────────────────┐")
		fmt.Println("│ Metric                   │                                    Value                                             │")
		fmt.Println("├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────┤")

		printSimpleTableRow("Requests Sent", fmt.Sprintf("%d", result.PacketsSent))
		printSimpleTableRow("Successful Requests", fmt.Sprintf("%d", result.PacketsReceived))

		if result.HTTPStatusCode > 0 {
			printSimpleTableRow("HTTP Status Code", fmt.Sprintf("%d", result.HTTPStatusCode))
		}

		if result.DNSLookupTime > 0 {
			printSimpleTableRow("DNS Lookup Time (ms)", fmt.Sprintf("%.2f", result.DNSLookupTime))
		}
		if result.TCPConnectTime > 0 {
			printSimpleTableRow("TCP Connect Time (ms)", fmt.Sprintf("%.2f", result.TCPConnectTime))
		}
		if result.TLSHandshakeTime > 0 {
			printSimpleTableRow("TLS Handshake Time (ms)", fmt.Sprintf("%.2f", result.TLSHandshakeTime))
		}

		if result.MeanLatency > 0 {
			printSimpleTableRow("Response Time (ms)", fmt.Sprintf("%.2f", result.MeanLatency))
		}

		fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────────────┘")
	}
}

func printEnhancedQoSResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                      ENHANCED QoS TEST RESULTS                                                  │")
	fmt.Println("└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")

	if len(results) > 0 {
		result := results[0]

		fmt.Println("┌──────────────────────────┬──────────────────────────────────────────────────────────────────────────────────────┐")
		fmt.Println("│ Metric                   │                                    Value                                             │")
		fmt.Println("├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────────────┤")

		if burstErr, ok := result.QoSResults["burst_error"].(string); ok && burstErr != "" {
			printSimpleTableRow("Burst Test Failed", burstErr)
		}
		if result.DSCPSent >= 0 {
			printSimpleTableRow("DSCP Sent", fmt.Sprintf("%d", result.DSCPSent))
		}
		if result.DSCPReceived >= 0 {
			printSimpleTableRow("DSCP Received", fmt.Sprintf("%d", result.DSCPReceived))
		}

		printSimpleTableRow("DSCP Status", func() string {
			if burstErr, ok := result.QoSResults["burst_error"].(string); ok && burstErr != "" {
				return "Burst failed"
			}
			if _, hasBurst := result.QoSResults["burst"].(map[string]interface{}); hasBurst &&
				len(extractDSCPMatchStats(result.QoSResults)) == 0 {
				if state, ok := extractServerReport(result.QoSResults); ok && state == ServerReportUnavailable {
					return "server report not received"
				}
				return "server match report missing"
			}
			if allMatched, ok := extractAllMatched(result.QoSResults); ok {
				if allMatched {
					matched, sent := computeDSCPMatchTotals(result.QoSResults)
					return fmt.Sprintf("All matched (%d/%d)", matched, sent)
				}
				if n := dscpNotMarkedCount(result.QoSResults); n > 0 {
					return fmt.Sprintf("Not all matched, %d not marked by this host", n)
				}
				return "Not all matched"
			}
			if result.DSCPSent >= 0 && result.DSCPReceived >= 0 {
				if result.DSCPNotMarked {
					return "Not marked by this host"
				}
				if result.DSCPRemarked {
					return fmt.Sprintf("Remarked (%d → %d)", result.DSCPSent, result.DSCPReceived)
				}
				return "Unchanged"
			}
			return "Unknown"
		}())

		printSimpleTableRow("Overall Throughput (Mbps)", fmt.Sprintf("%.2f", result.MeanThroughput))

		fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────────────┘")

		if len(result.QoSResults) > 0 {
			printPerDSCPClassTable(result)
		}
	}
}

// printPerDSCPClassTable renders per-DSCP traffic and match results.
// A dscp_match payload adds MATCH cells and an overall match summary.
// Stats-only burst rows show "-" for traffic columns. Without match data,
// the table contains traffic columns only.
func printPerDSCPClassTable(result TestResult) {
	matchStats := extractDSCPMatchStats(result.QoSResults)
	hasMatch := matchStats != nil

	fmt.Println("\n┌─────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                 PER-DSCP CLASS RESULTS                                     │")
	printPerDSCPHeader(hasMatch)

	switch {
	case hasMatch:
		printPerDSCPMatchRows(result.QoSResults, matchStats)

	default:

		keys := make([]string, 0, len(result.QoSResults))
		for key := range result.QoSResults {
			if strings.HasPrefix(key, "dscp_") {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			if dscpData, ok := result.QoSResults[key].(map[string]interface{}); ok {
				printPerDSCPRow(key, dscpData, nil, false)
			}
		}
	}

	printPerDSCPFooter(hasMatch, result.QoSResults)
}

// printPerDSCPMatchRows renders the per-DSCP rows when wire-match statistics
// are present: one row per DSCP value known to the payload, ascending for
// deterministic output. A DSCP with dscp_N traffic data merges it into the
// traffic columns; a stats-only DSCP (burst mode carries no dscp_N entries)
// renders "-" for traffic and keeps its DSCP/MATCH cells. The burst
// container itself is suppressed — it is an aggregate, not a per-DSCP class.
func printPerDSCPMatchRows(qosResults map[string]interface{}, matchStats map[int]DSCPMatchStat) {
	traffic := make(map[int]map[string]interface{})
	for key, value := range qosResults {
		if key == "burst" {
			continue
		}
		dscpData, ok := value.(map[string]interface{})
		if !ok {
			continue
		}
		if dscpVal, err := strconv.Atoi(strings.TrimPrefix(key, "dscp_")); err == nil {
			traffic[dscpVal] = dscpData
		}
	}

	for dscpVal := 0; dscpVal <= 63; dscpVal++ {
		_, hasStat := matchStats[dscpVal]
		data, hasData := traffic[dscpVal]
		if !hasStat && !hasData {
			continue
		}
		if !hasData {
			data = nil
		}
		printPerDSCPRow(fmt.Sprintf("dscp_%d", dscpVal), data, matchStats, true)
	}
}

// printPerDSCPHeader prints the column headers between the PER-DSCP box top
// and the first row; hasMatch selects the variant with the MATCH column.
func printPerDSCPHeader(hasMatch bool) {
	if hasMatch {
		fmt.Println("├─────────┬─────────┬─────────────┬─────────────┬─────────────┬─────────────┬─────────────┬─────────────┤")
		fmt.Println("│  DSCP   │ Recvd   │ Throughput  │ Packet Loss │   Latency   │   Jitter    │   Status    │    Match    │")
		fmt.Println("│         │         │    (Mbps)   │     (%)     │    (ms)     │    (ms)     │             │             │")
		fmt.Println("├─────────┼─────────┼─────────────┼─────────────┼─────────────┼─────────────┼─────────────┼─────────────┤")
		return
	}
	fmt.Println("├─────────┬─────────┬─────────────┬─────────────┬─────────────┬─────────────┬─────────────┤")
	fmt.Println("│  DSCP   │ Recvd   │ Throughput  │ Packet Loss │   Latency   │   Jitter    │   Status    │")
	fmt.Println("│         │         │    (Mbps)   │     (%)     │    (ms)     │    (ms)     │             │")
	fmt.Println("├─────────┼─────────┼─────────────┼─────────────┼─────────────┼─────────────┼─────────────┤")
}

// printPerDSCPRow renders traffic fields and an optional MATCH cell.
// A nil dscpData map uses "-" for traffic; missing fields in a non-nil map
// use "N/A".
func printPerDSCPRow(key string, dscpData map[string]interface{}, matchStats map[int]DSCPMatchStat, hasMatch bool) {
	dscp := strings.TrimPrefix(key, "dscp_")

	noTraffic := "-"
	if dscpData != nil {
		noTraffic = "N/A"
	}

	dscpReceived := noTraffic
	if val, ok := dscpData["dscp_received"].(int); ok {
		dscpReceived = fmt.Sprintf("%d", val)
	}

	throughput := noTraffic
	if val, ok := dscpData["throughput"].(float64); ok {
		throughput = fmt.Sprintf("%.2f", val)
	}

	packetLoss := noTraffic
	if val, ok := dscpData["packet_loss"].(float64); ok {
		packetLoss = fmt.Sprintf("%.2f", val)
	}

	latency := noTraffic
	if val, ok := dscpData["latency"].(float64); ok {
		latency = fmt.Sprintf("%.2f", val)
	}

	jitter := noTraffic
	if val, ok := dscpData["jitter"].(float64); ok {
		jitter = fmt.Sprintf("%.2f", val)
	}

	status := "OK"
	if remarked, ok := dscpData["dscp_remarked"].(bool); ok && remarked {
		status = "Remarked"
	}
	if notMarked, ok := dscpData["dscp_not_marked"].(bool); ok && notMarked {
		status = "Not marked"
	}

	if hasMatch {
		matchCell := "-"
		if dscpVal, err := strconv.Atoi(dscp); err == nil {
			if stat, found := matchStats[dscpVal]; found {
				matchCell = formatDSCPMatchCell(stat, stat.Sent)
			}
		}
		fmt.Printf("│ %-7s │ %-7s │ %-11s │ %-11s │ %-11s │ %-11s │ %-11s │ %-11s │\n",
			dscp, dscpReceived, throughput, packetLoss, latency, jitter, status, matchCell)
		return
	}

	fmt.Printf("│ %-7s │ %-7s │ %-11s │ %-11s │ %-11s │ %-11s │ %-11s │\n",
		dscp, dscpReceived, throughput, packetLoss, latency, jitter, status)
}

// printPerDSCPFooter closes the PER-DSCP table and, when the burst payload
// carries an all_matched flag, prints the overall match summary line.
func printPerDSCPFooter(hasMatch bool, qosResults map[string]interface{}) {
	if hasMatch {
		fmt.Println("└─────────┴─────────┴─────────────┴─────────────┴─────────────┴─────────────┴─────────────┴─────────────┘")
		if allMatched, ok := extractAllMatched(qosResults); ok {
			switch {
			case allMatched:
				fmt.Println("All DSCP values matched: yes")

			default:
				fmt.Println("All DSCP values matched: no (see MATCH column)")
			}
		}
		return
	}
	fmt.Println("└─────────┴─────────┴─────────────┴─────────────┴─────────────┴─────────────┴─────────────┘")
}

// formatDSCPMatchCell renders the MATCH cell for one per-DSCP row. sent is
// the effective sent count (normally stat.Sent) and gates the empty cell:
//
//	sent == 0                                    → "-"
//	Matched == sent, no remark, no unknown       → "matched/sent" (clean match)
//	Remarked > 0                                 → "remarked"
//	NotMarked > 0                                → "not marked"
//	Unknown > 0                                  → "unknown"
//	otherwise (silent partial loss)              → "matched/sent"
func formatDSCPMatchCell(stat DSCPMatchStat, sent int) string {
	if sent == 0 {
		return "-"
	}
	if stat.Remarked > 0 {
		return "remarked"
	}
	if stat.NotMarked > 0 {
		return "not marked"
	}
	if stat.Unknown > 0 {
		return "unknown"
	}
	return fmt.Sprintf("%d/%d", stat.Matched, sent)
}

// QoS burst server-report states live at
// QoSResults["burst"]["server_report"]. ServerReportMissingMatch means the
// server answered without per-DSCP data; ServerReportUnavailable means no
// control reply arrived.
const (
	// ServerReportOK means the report arrived carrying per-DSCP match data.
	ServerReportOK = "ok"
	// ServerReportMissingMatch means a result arrived but carried no
	// per-DSCP match data.
	ServerReportMissingMatch = "missing_match"
	// ServerReportUnavailable means no control reply was received, so the
	// match dimension was never observed. This is a transport failure and
	// must never be reported as a server version problem.
	ServerReportUnavailable = "unavailable"
)

// extractServerReport reads QoSResults["burst"]["server_report"].
// Absent, empty or non-string values return present=false; callers treat
// these as ServerReportMissingMatch.
func extractServerReport(qosResults map[string]interface{}) (string, bool) {
	burst, ok := qosResults["burst"].(map[string]interface{})
	if !ok {
		return "", false
	}
	state, ok := burst["server_report"].(string)
	if !ok || state == "" {
		return "", false
	}
	return state, true
}

// extractDSCPMatchStats reads the per-DSCP wire-match payload the client
// serves at QoSResults["burst"]["dscp_match"] and indexes it by DSCP value
// for row lookup. It returns nil when the burst container or the dscp_match
// slice is absent, wrong-typed, or empty, so the display can skip the MATCH
// column instead of panicking.
func extractDSCPMatchStats(qosResults map[string]interface{}) map[int]DSCPMatchStat {
	burst, ok := qosResults["burst"].(map[string]interface{})
	if !ok {
		return nil
	}
	stats, ok := burst["dscp_match"].([]DSCPMatchStat)
	if !ok || len(stats) == 0 {
		return nil
	}
	indexed := make(map[int]DSCPMatchStat, len(stats))
	for _, stat := range stats {
		indexed[stat.DSCP] = stat
	}
	return indexed
}

// extractAllMatched reads QoSResults["burst"]["all_matched"] defensively and
// reports whether the flag was present at all.
func extractAllMatched(qosResults map[string]interface{}) (bool, bool) {
	burst, ok := qosResults["burst"].(map[string]interface{})
	if !ok {
		return false, false
	}
	allMatched, ok := burst["all_matched"].(bool)
	return allMatched, ok
}

// dscpNotMarkedCount is how many DSCP values of a burst run the sending
// host did not mark packets with.
func dscpNotMarkedCount(qosResults map[string]interface{}) int {
	n := 0
	for _, st := range extractDSCPMatchStats(qosResults) {
		if st.NotMarked > 0 {
			n++
		}
	}
	return n
}

// computeDSCPMatchTotals sums the matched and sent packet counts across all
// per-DSCP wire statistics in QoSResults["burst"]["dscp_match"].
func computeDSCPMatchTotals(qosResults map[string]interface{}) (int, int) {
	stats := extractDSCPMatchStats(qosResults)
	var matched, sent int
	for _, st := range stats {
		matched += st.Matched
		sent += st.Sent
	}
	return matched, sent
}

// Helper functions
func printBasicThroughputTable(testType string, resultsBySize map[TestSize]TestResult, suffix string) {
	fmt.Printf("\n┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐\n")
	enhancedBoxTitle(40, 51, strings.ToUpper(testType)+" THROUGHPUT ANALYSIS", suffix)
	fmt.Printf("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┬──────────────────────────┤\n")
	fmt.Printf("│ Metric                   │   Small          │  Medium          │  Large           │        Notes             │\n")
	fmt.Printf("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┼──────────────────────────┤\n")

	printTableRowWithNotes("Min Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MinThroughput),
		getValueOrDash(resultsBySize[MediumTest].MinThroughput),
		getValueOrDash(resultsBySize[LargeTest].MinThroughput),
		"Lowest sustained rate")

	printTableRowWithNotes("Avg Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MeanThroughput),
		getValueOrDash(resultsBySize[MediumTest].MeanThroughput),
		getValueOrDash(resultsBySize[LargeTest].MeanThroughput),
		"Average sustained rate")

	printTableRowWithNotes("Max Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MaxThroughput),
		getValueOrDash(resultsBySize[MediumTest].MaxThroughput),
		getValueOrDash(resultsBySize[LargeTest].MaxThroughput),
		"Peak burst rate")

	fmt.Printf("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┴──────────────────────────┘\n")
}

func printTCPRetransmitRow(metric string, resultsBySize map[TestSize]TestResult) {
	var values [3]string
	var method string

	for i, size := range []TestSize{SmallTest, MediumTest, LargeTest} {
		result := resultsBySize[size]
		switch metric {
		case "Total Retransmissions":
			switch {
			case result.TCPTotalRetransmissions > 0:
				values[i] = fmt.Sprintf("%d", result.TCPTotalRetransmissions)

			default:
				values[i] = "-"
			}
		case "Fast Retransmissions":
			switch {
			case result.TCPFastRetransmissions > 0:
				values[i] = fmt.Sprintf("%d", result.TCPFastRetransmissions)

			default:
				values[i] = "-"
			}
		case "Timeout Retransmissions":
			switch {
			case result.TCPTimeoutRetransmissions > 0:
				values[i] = fmt.Sprintf("%d", result.TCPTimeoutRetransmissions)

			default:
				values[i] = "-"
			}
		case "RTO Timeouts":
			switch {
			case result.TCPRTOTimeouts > 0:
				values[i] = fmt.Sprintf("%d", result.TCPRTOTimeouts)

			default:
				values[i] = "-"
			}
		case "RTO Recoveries":
			switch {
			case result.TCPRTORecoveries > 0:
				values[i] = fmt.Sprintf("%d", result.TCPRTORecoveries)

			default:
				values[i] = "-"
			}
		default:
			values[i] = "-"
		}
		if result.TCPRetransmitMethod != "" && method == "" {
			method = result.TCPRetransmitMethod
		}
	}

	if method == "" {
		method = "not available"
	}

	fmt.Printf("│ %-24s │ %-16s │ %-16s │ %-16s │ %-24s │\n", metric, values[0], values[1], values[2], method)
}

func printTimingRow(metric string, resultsBySize map[TestSize]TestResult, getter func(TestResult) float64) {
	var values [3]string
	var notes string

	for i, size := range []TestSize{SmallTest, MediumTest, LargeTest} {
		result := resultsBySize[size]
		value := getter(result)
		switch {
		case value > 0:
			values[i] = fmt.Sprintf("%.2f", value)

		default:
			values[i] = "-"
		}
	}

	switch metric {
	case "TCP Connect Time (ms)":
		notes = "Connection establishment"
	case "Time to First Byte (ms)":
		notes = "Server response time"
	case "TLS Handshake Time (ms)":
		notes = "SSL/TLS negotiation"
	default:
		notes = ""
	}

	fmt.Printf("│ %-24s │ %-16s │ %-16s │ %-16s │ %-24s │\n", metric, values[0], values[1], values[2], notes)
}

func printIntervalMetricsSummary(testType string, resultsBySize map[TestSize]TestResult, suffix string) {
	hasIntervalData := false
	for _, result := range resultsBySize {
		if len(result.IntervalMetrics) > 0 {
			hasIntervalData = true
			break
		}
	}

	if !hasIntervalData {
		return
	}

	fmt.Printf("\n┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐\n")
	enhancedBoxTitle(36, 50, strings.ToUpper(testType)+" INTERVAL METRICS SUMMARY", suffix)
	fmt.Printf("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┬──────────────────────────┤\n")
	fmt.Printf("│ Metric                   │   Small          │  Medium          │  Large           │        Notes             │\n")
	fmt.Printf("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┼──────────────────────────┤\n")

	for i, size := range []TestSize{SmallTest, MediumTest, LargeTest} {
		result := resultsBySize[size]
		var intervalCount string
		switch {
		case len(result.IntervalMetrics) > 0:
			intervalCount = fmt.Sprintf("%d", len(result.IntervalMetrics))

		default:
			intervalCount = "-"
		}

		switch {
		case i == 0:
			fmt.Printf("│ %-24s │ %-16s │", "Intervals Captured", intervalCount)

		case i == 1:
			fmt.Printf(" %-16s │", intervalCount)

		default:
			fmt.Printf(" %-16s │ %-24s │\n", intervalCount, "Measurement points")
		}
	}

	fmt.Printf("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┴──────────────────────────┘\n")
}

func printTableRowWithNotes(metric, small, medium, large, notes string) {
	fmt.Printf("│ %-24s │ %-16s │ %-16s │ %-16s │ %-24s │\n", metric, small, medium, large, notes)
}

// printEnhancedBanner prints a centred, boxed section title using the same
// box width as the other enhanced sections.
func printEnhancedBanner(title string) {
	const inner = 114
	pad := inner - len([]rune(title))
	if pad < 0 {
		pad = 0
	}
	left := pad / 2
	right := pad - left
	fmt.Println("┌" + strings.Repeat("─", inner) + "┐")
	fmt.Println("│" + strings.Repeat(" ", left) + title + strings.Repeat(" ", right) + "│")
	fmt.Println("└" + strings.Repeat("─", inner) + "┘")
}
