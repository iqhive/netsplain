package common

import (
	"fmt"
	"strings"
)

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
	displayPerAddress(grouped.DNSResults, printEnhancedDNSResults)
	displayPerAddress(grouped.HTTPResults, printEnhancedHTTPResults)
	displayPerAddress(grouped.QoSResults, printEnhancedQoSResults)
	// Bufferbloat and MTU carry no per-size breakdown, so the standard
	// tables are the detailed view.
	displayPerAddress(grouped.BufferbloatResults, DisplayBufferbloatResults)
	displayPerAddress(grouped.MTUResults, DisplayMTUResults)
}

func printEnhancedTCPResults(results []TestResult) {
	printEnhancedTCPResultsTitled("ENHANCED TCP TEST RESULTS", results)
}

// printEnhancedTCPResultsTitled renders the enhanced TCP sections under the
// given banner title; shared by the TCP, TCP Fast Open and TLS Fast Open
// groups.
func printEnhancedTCPResultsTitled(title string, results []TestResult) {
	printEnhancedBanner(title)

	// Group results by size
	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	// Basic throughput table
	printBasicThroughputTable("TCP", resultsBySize)

	// TCP-specific metrics
	fmt.Println("\n┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                        TCP RETRANSMISSION ANALYSIS                                              │")
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┬──────────────────────────┤")
	fmt.Println("│ Metric                   │   Small (1KB)    │  Medium (64KB)   │  Large (1MB)     │        Method            │")
	fmt.Println("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┼──────────────────────────┤")

	printTCPRetransmitRow("Total Retransmissions", resultsBySize)
	printTCPRetransmitRow("Fast Retransmissions", resultsBySize)
	printTCPRetransmitRow("Timeout Retransmissions", resultsBySize)
	printTCPRetransmitRow("RTO Timeouts", resultsBySize)
	printTCPRetransmitRow("RTO Recoveries", resultsBySize)

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┴──────────────────────────┘")

	// Connection timing details
	fmt.Println("\n┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                          CONNECTION TIMING DETAILS                                              │")
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┬──────────────────────────┤")
	fmt.Println("│ Metric                   │   Small (1KB)    │  Medium (64KB)   │  Large (1MB)     │        Notes             │")
	fmt.Println("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┼──────────────────────────┤")

	printTimingRow("TCP Connect Time (ms)", resultsBySize, func(r TestResult) float64 { return r.TCPConnectTime })
	printTimingRow("Time to First Byte (ms)", resultsBySize, func(r TestResult) float64 { return r.TimeToFirstByte })
	printTimingRow("TLS Handshake Time (ms)", resultsBySize, func(r TestResult) float64 { return r.TLSHandshakeTime })

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┴──────────────────────────┘")

	// Interval metrics summary
	printIntervalMetricsSummary("TCP", resultsBySize)
}

func printEnhancedUDPResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                      ENHANCED UDP TEST RESULTS                                                  │")
	fmt.Println("└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	printBasicThroughputTable("UDP", resultsBySize)
	printIntervalMetricsSummary("UDP", resultsBySize)
}

func printEnhancedQUICResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                     ENHANCED QUIC TEST RESULTS                                                  │")
	fmt.Println("└──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘")

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	printBasicThroughputTable("QUIC", resultsBySize)
	printIntervalMetricsSummary("QUIC", resultsBySize)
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

		if result.DSCPSent >= 0 {
			printSimpleTableRow("DSCP Sent", fmt.Sprintf("%d", result.DSCPSent))
		}
		if result.DSCPReceived >= 0 {
			printSimpleTableRow("DSCP Received", fmt.Sprintf("%d", result.DSCPReceived))
		}

		printSimpleTableRow("DSCP Status", func() string {
			if result.DSCPSent >= 0 && result.DSCPReceived >= 0 {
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
			fmt.Println("\n┌─────────────────────────────────────────────────────────────────────────────────────────┐")
			fmt.Println("│                                 PER-DSCP CLASS RESULTS                                     │")
			fmt.Println("├─────────┬─────────┬─────────────┬─────────────┬─────────────┬─────────────┬─────────────┤")
			fmt.Println("│  DSCP   │ Recvd   │ Throughput  │ Packet Loss │   Latency   │   Jitter    │   Status    │")
			fmt.Println("│         │         │    (Mbps)   │     (%)     │    (ms)     │    (ms)     │             │")
			fmt.Println("├─────────┼─────────┼─────────────┼─────────────┼─────────────┼─────────────┼─────────────┤")

			for key, value := range result.QoSResults {
				if dscpData, ok := value.(map[string]interface{}); ok {
					dscp := strings.TrimPrefix(key, "dscp_")

					dscpReceived := "N/A"
					if val, ok := dscpData["dscp_received"].(int); ok {
						dscpReceived = fmt.Sprintf("%d", val)
					}

					throughput := "N/A"
					if val, ok := dscpData["throughput"].(float64); ok {
						throughput = fmt.Sprintf("%.2f", val)
					}

					packetLoss := "N/A"
					if val, ok := dscpData["packet_loss"].(float64); ok {
						packetLoss = fmt.Sprintf("%.2f", val)
					}

					latency := "N/A"
					if val, ok := dscpData["latency"].(float64); ok {
						latency = fmt.Sprintf("%.2f", val)
					}

					jitter := "N/A"
					if val, ok := dscpData["jitter"].(float64); ok {
						jitter = fmt.Sprintf("%.2f", val)
					}

					status := "OK"
					if remarked, ok := dscpData["dscp_remarked"].(bool); ok && remarked {
						status = "Remarked"
					}

					fmt.Printf("│ %-7s │ %-7s │ %-11s │ %-11s │ %-11s │ %-11s │ %-11s │\n",
						dscp, dscpReceived, throughput, packetLoss, latency, jitter, status)
				}
			}

			fmt.Println("└─────────┴─────────┴─────────────┴─────────────┴─────────────┴─────────────┴─────────────┘")
		}
	}
}

func printBasicThroughputTable(testType string, resultsBySize map[TestSize]TestResult) {
	fmt.Printf("\n┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐\n")
	fmt.Printf("│                                        %s THROUGHPUT ANALYSIS                                                   │\n", strings.ToUpper(testType))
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

func printIntervalMetricsSummary(testType string, resultsBySize map[TestSize]TestResult) {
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
	fmt.Printf("│                                    %s INTERVAL METRICS SUMMARY                                                  │\n", strings.ToUpper(testType))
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
