package common

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

type GroupedResults struct {
	TCPResults []TestResult
	// TCPFastOpenResults and TLSFastOpenResults hold the Fast Open variants
	// separately so they render as their own tables instead of being
	// silently dropped (or colliding with plain TCP results of the same
	// size).
	TCPFastOpenResults []TestResult
	TLSFastOpenResults []TestResult
	UDPResults         []TestResult
	QUICResults        []TestResult
	// MPQUICResults holds the multipath QUIC test (--mp-quic), rendered as
	// its own table with a per-path breakdown.
	MPQUICResults      []TestResult
	DNSResults         []TestResult
	HTTPResults        []TestResult
	QoSResults         []TestResult
	MTUResults         []TestResult
	BufferbloatResults []TestResult
	MSSClampResults    []TestResult
}

// GroupResultsByType collects measurements for each test type, preserving their input order within each group.
func GroupResultsByType(results []TestResult) GroupedResults {
	grouped := GroupedResults{}

	for _, result := range results {
		switch result.Type {
		case TCPTest:
			grouped.TCPResults = append(grouped.TCPResults, result)
		case TCPFastOpenTest:
			grouped.TCPFastOpenResults = append(grouped.TCPFastOpenResults, result)
		case TLSFastOpenTest:
			grouped.TLSFastOpenResults = append(grouped.TLSFastOpenResults, result)
		case UDPTest:
			grouped.UDPResults = append(grouped.UDPResults, result)
		case QUICTest:
			grouped.QUICResults = append(grouped.QUICResults, result)
		case MPQUICTest:
			grouped.MPQUICResults = append(grouped.MPQUICResults, result)
		case DNSTest:
			grouped.DNSResults = append(grouped.DNSResults, result)
		case HTTPTest:
			grouped.HTTPResults = append(grouped.HTTPResults, result)
		case QoSTest:
			grouped.QoSResults = append(grouped.QoSResults, result)
		case MTUTest:
			grouped.MTUResults = append(grouped.MTUResults, result)
		case BufferbloatTest:
			grouped.BufferbloatResults = append(grouped.BufferbloatResults, result)
		case MSSClampTest:

			grouped.MSSClampResults = append(grouped.MSSClampResults, result)
		}
	}

	return grouped
}

// AddressGroup is the subset of a result group measured against one server
// address.
type AddressGroup struct {
	Address string
	Results []TestResult
}

// GroupResultsByAddress partitions results by the address they were measured
// against, preserving first-seen order; results without an address form one
// group.
func GroupResultsByAddress(results []TestResult) []AddressGroup {
	groups := splitByAddress(results)
	out := make([]AddressGroup, len(groups))
	for i, g := range groups {
		out[i] = AddressGroup(g)
	}
	return out
}

// DisplayMSSClampResults renders the MSS clamp detection verdict and the
// per-hop measurements.
func DisplayMSSClampResults(results []TestResult) {
	for _, result := range results {
		headers := []string{"Metric", "Value"}
		verdict := "no"
		if result.MSSClampDetected {
			verdict = fmt.Sprintf("yes (at hop %d)", result.MSSClampHop)
		}
		rows := []TableRow{{Metric: "MSS Clamping Detected", Data: []string{verdict}}}
		for _, hop := range result.MSSClampResults {
			value := fmt.Sprintf("MSS %d -> %d", hop.OriginalMSS, hop.ReceivedMSS)
			if hop.HopAddress != "" {
				value = hop.HopAddress + "  " + value
			}
			if hop.Clamped {
				value += " (clamped)"
			}
			if hop.Error != "" {
				value += " error: " + hop.Error
			}
			rows = append(rows, TableRow{Metric: fmt.Sprintf("Hop TTL %d", hop.TTL), Data: []string{value}})
		}
		DisplayTable("MSS CLAMP DETECTION RESULTS", headers, rows)
	}
}

// addressGroup is the subset of a result group measured against one server
// address.
type addressGroup struct {
	Address string
	Results []TestResult
}

// splitByAddress partitions results by the address they were measured
// against, preserving first-seen order. Results without an address form a
// single group. Rendering each address separately keeps dual-stack runs from
// overwriting one family's rows with the other's (the per-size tables keep
// one result per size).
func splitByAddress(results []TestResult) []addressGroup {
	var groups []addressGroup
	index := make(map[string]int)
	for _, r := range results {
		i, ok := index[r.Address]
		if !ok {
			i = len(groups)
			index[r.Address] = i
			groups = append(groups, addressGroup{Address: r.Address})
		}
		groups[i].Results = append(groups[i].Results, r)
	}
	return groups
}

// displayPerAddress renders results with display once per server address,
// labelling each table when more than one address was tested.
func displayPerAddress(results []TestResult, display func([]TestResult)) {
	if len(results) == 0 {
		return
	}
	groups := splitByAddress(results)
	for _, g := range groups {
		if len(groups) > 1 && g.Address != "" {
			fmt.Printf("Server address: %s\n", g.Address)
		}
		display(g.Results)
		fmt.Println()
	}
}

// PrintGroupedResults writes the populated measurement groups to standard output.
func PrintGroupedResults(grouped GroupedResults) {
	displayPerAddress(grouped.TCPResults, DisplayTCPResults)
	displayPerAddress(grouped.TCPFastOpenResults, func(r []TestResult) { displayTCPResultsTitled(tcpFastOpenTableTitle, r) })
	displayPerAddress(grouped.TLSFastOpenResults, func(r []TestResult) { displayTCPResultsTitled(tlsFastOpenTableTitle, r) })
	displayPerAddress(grouped.UDPResults, DisplayUDPResults)
	displayPerAddress(grouped.QUICResults, DisplayQUICResults)
	displayPerAddress(grouped.MPQUICResults, DisplayMPQUICResults)
	displayPerAddress(grouped.DNSResults, DisplayDNSResults)
	displayPerAddress(grouped.HTTPResults, DisplayHTTPResults)
	displayPerAddress(grouped.QoSResults, DisplayQoSResults)
	displayPerAddress(grouped.BufferbloatResults, DisplayBufferbloatResults)
	displayPerAddress(grouped.MTUResults, DisplayMTUResults)
	displayPerAddress(grouped.MSSClampResults, DisplayMSSClampResults)
}

func printTCPGroupedResults(results []TestResult) {
	fmt.Println("┌───────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                 TCP TEST RESULTS                                  │")
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┤")
	fmt.Println("│ Metric                   │   Small (1KB)    │  Medium (64KB)   │  Large (1MB)     │")
	fmt.Println("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┤")

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	printTableRow("Min Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MinThroughput),
		getValueOrDash(resultsBySize[MediumTest].MinThroughput),
		getValueOrDash(resultsBySize[LargeTest].MinThroughput))

	printTableRow("Avg Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MeanThroughput),
		getValueOrDash(resultsBySize[MediumTest].MeanThroughput),
		getValueOrDash(resultsBySize[LargeTest].MeanThroughput))

	printTableRow("Max Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MaxThroughput),
		getValueOrDash(resultsBySize[MediumTest].MaxThroughput),
		getValueOrDash(resultsBySize[LargeTest].MaxThroughput))

	printTableRow("Duration (s)",
		getDurationOrDash(resultsBySize[SmallTest].Duration),
		getDurationOrDash(resultsBySize[MediumTest].Duration),
		getDurationOrDash(resultsBySize[LargeTest].Duration))

	printTableRow("Data Transferred",
		getBytesOrDash(resultsBySize[SmallTest].BytesSent),
		getBytesOrDash(resultsBySize[MediumTest].BytesSent),
		getBytesOrDash(resultsBySize[LargeTest].BytesSent))

	printTableRow("Average Speed",
		getAverageSpeedOrDash(resultsBySize[SmallTest].BytesSent, resultsBySize[SmallTest].Duration),
		getAverageSpeedOrDash(resultsBySize[MediumTest].BytesSent, resultsBySize[MediumTest].Duration),
		getAverageSpeedOrDash(resultsBySize[LargeTest].BytesSent, resultsBySize[LargeTest].Duration))

	printTableRow("Time to First Byte (ms)",
		getTTFBOrDash(resultsBySize[SmallTest].TimeToFirstByte),
		getTTFBOrDash(resultsBySize[MediumTest].TimeToFirstByte),
		getTTFBOrDash(resultsBySize[LargeTest].TimeToFirstByte))

	if len(results) > 0 {
		r := results[0]
		if r.ECNECT0+r.ECNECT1+r.ECNCE > 0 {
			printSimpleTableRow("ECN (ECT0/ECT1/CE)", fmt.Sprintf("%d / %d / %d", r.ECNECT0, r.ECNECT1, r.ECNCE))
		}
		if len(r.DSCPHistogram) > 0 {
			printSimpleTableRow("DSCP (top)", formatTopDSCP(r.DSCPHistogram, 5))
		}
	}

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┘")
}

func printUDPGroupedResults(results []TestResult) {
	fmt.Println("┌───────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                 UDP TEST RESULTS                                  │")
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┤")

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	fmt.Printf("│ Metric                   │  Small (%4dB)   │  Medium (%4dB) │  Large (%4dB)    │\n", resultsBySize[SmallTest].RequestSize, resultsBySize[MediumTest].RequestSize, resultsBySize[LargeTest].RequestSize)
	fmt.Println("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┤")

	printTableRow("Min Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MinThroughput),
		getValueOrDash(resultsBySize[MediumTest].MinThroughput),
		getValueOrDash(resultsBySize[LargeTest].MinThroughput))

	printTableRow("Avg Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MeanThroughput),
		getValueOrDash(resultsBySize[MediumTest].MeanThroughput),
		getValueOrDash(resultsBySize[LargeTest].MeanThroughput))

	printTableRow("Max Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MaxThroughput),
		getValueOrDash(resultsBySize[MediumTest].MaxThroughput),
		getValueOrDash(resultsBySize[LargeTest].MaxThroughput))

	printTableRow("Packets Sent",
		getPacketsOrDash(resultsBySize[SmallTest].PacketsSent),
		getPacketsOrDash(resultsBySize[MediumTest].PacketsSent),
		getPacketsOrDash(resultsBySize[LargeTest].PacketsSent))

	printTableRow("Packets Received",
		getPacketsOrDash(resultsBySize[SmallTest].PacketsReceived),
		getPacketsOrDash(resultsBySize[MediumTest].PacketsReceived),
		getPacketsOrDash(resultsBySize[LargeTest].PacketsReceived))

	printTableRow("Packet Loss (%)",
		getPacketLossOrDash(resultsBySize[SmallTest].PacketLoss),
		getPacketLossOrDash(resultsBySize[MediumTest].PacketLoss),
		getPacketLossOrDash(resultsBySize[LargeTest].PacketLoss))

	if len(results) > 0 {
		r := results[0]
		if r.ECNECT0+r.ECNECT1+r.ECNCE > 0 {
			printSimpleTableRow("ECN (ECT0/ECT1/CE)", fmt.Sprintf("%d / %d / %d", r.ECNECT0, r.ECNECT1, r.ECNCE))
		}
		if len(r.DSCPHistogram) > 0 {
			printSimpleTableRow("DSCP (top)", formatTopDSCP(r.DSCPHistogram, 5))
		}
	}

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┘")
}

func printQUICGroupedResults(results []TestResult) {
	fmt.Println("┌───────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                QUIC TEST RESULTS                                  │")
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┤")
	fmt.Println("│ Metric                   │   Small (1KB)    │  Medium (64KB)   │  Large (1MB)     │")
	fmt.Println("├──────────────────────────┼──────────────────┼──────────────────┼──────────────────┤")

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	printTableRow("Min Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MinThroughput),
		getValueOrDash(resultsBySize[MediumTest].MinThroughput),
		getValueOrDash(resultsBySize[LargeTest].MinThroughput))

	printTableRow("Avg Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MeanThroughput),
		getValueOrDash(resultsBySize[MediumTest].MeanThroughput),
		getValueOrDash(resultsBySize[LargeTest].MeanThroughput))

	printTableRow("Max Throughput (Mbps)",
		getValueOrDash(resultsBySize[SmallTest].MaxThroughput),
		getValueOrDash(resultsBySize[MediumTest].MaxThroughput),
		getValueOrDash(resultsBySize[LargeTest].MaxThroughput))

	printTableRow("Min Latency (ms)",
		getLatencyOrDash(resultsBySize[SmallTest].MinLatency),
		getLatencyOrDash(resultsBySize[MediumTest].MinLatency),
		getLatencyOrDash(resultsBySize[LargeTest].MinLatency))

	printTableRow("Avg Latency (ms)",
		getLatencyOrDash(resultsBySize[SmallTest].MeanLatency),
		getLatencyOrDash(resultsBySize[MediumTest].MeanLatency),
		getLatencyOrDash(resultsBySize[LargeTest].MeanLatency))

	if len(results) > 0 {
		r := results[0]
		if r.ECNECT0+r.ECNECT1+r.ECNCE > 0 {
			printSimpleTableRow("ECN (ECT0/ECT1/CE)", fmt.Sprintf("%d / %d / %d", r.ECNECT0, r.ECNECT1, r.ECNCE))
		}
		if len(r.DSCPHistogram) > 0 {
			printSimpleTableRow("DSCP (top)", formatTopDSCP(r.DSCPHistogram, 5))
		}
	}

	printTableRow("Max Latency (ms)",
		getLatencyOrDash(resultsBySize[SmallTest].MaxLatency),
		getLatencyOrDash(resultsBySize[MediumTest].MaxLatency),
		getLatencyOrDash(resultsBySize[LargeTest].MaxLatency))

	printTableRow("Min Jitter (ms)",
		getJitterOrDash(resultsBySize[SmallTest].MinJitter),
		getJitterOrDash(resultsBySize[MediumTest].MinJitter),
		getJitterOrDash(resultsBySize[LargeTest].MinJitter))

	printTableRow("Avg Jitter (ms)",
		getJitterOrDash(resultsBySize[SmallTest].MeanJitter),
		getJitterOrDash(resultsBySize[MediumTest].MeanJitter),
		getJitterOrDash(resultsBySize[LargeTest].MeanJitter))

	printTableRow("Max Jitter (ms)",
		getJitterOrDash(resultsBySize[SmallTest].MaxJitter),
		getJitterOrDash(resultsBySize[MediumTest].MaxJitter),
		getJitterOrDash(resultsBySize[LargeTest].MaxJitter))

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┘")
}

func printBufferbloatGroupedResults(results []TestResult) {
	fmt.Println("┌───────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                              BUFFERBLOAT TEST RESULTS                              │")
	fmt.Println("├──────────────────────────┬─────────────────────────────────────────────────────────┤")
	fmt.Println("│ Metric                   │ Value                                                   │")
	fmt.Println("├──────────────────────────┼─────────────────────────────────────────────────────────┤")

	if len(results) > 0 {
		result := results[0]

		if result.BaselineLatencyMs > 0 {
			printSimpleTableRow("Baseline Latency (ms)", fmt.Sprintf("%.2f", result.BaselineLatencyMs))
		}
		if result.DownlinkLoadedLatencyMs > 0 {
			printSimpleTableRow("Loaded Latency (ms)", fmt.Sprintf("%.2f", result.DownlinkLoadedLatencyMs))
		}
		if result.BufferbloatMs != 0 {
			printSimpleTableRow("Bufferbloat (ms)", fmt.Sprintf("%.2f", result.BufferbloatMs))
		}

		if result.MeanThroughput > 0 {
			printSimpleTableRow("Avg Throughput (Mbps)", fmt.Sprintf("%.2f", result.MeanThroughput))
		}
		if result.MinThroughput > 0 || result.MaxThroughput > 0 {
			printSimpleTableRow("Min/Median/Max Throughput (Mbps)", fmt.Sprintf("%.2f / %.2f / %.2f", result.MinThroughput, result.MedianThroughput, result.MaxThroughput))
		}

		if result.ECNECT0 > 0 || result.ECNECT1 > 0 || result.ECNCE > 0 {
			printSimpleTableRow("ECN ECT(0)/ECT(1)/CE", fmt.Sprintf("%d / %d / %d", result.ECNECT0, result.ECNECT1, result.ECNCE))
		}
		if result.TCPTotalRetransmissions > 0 || result.TCPFastRetransmissions > 0 || result.TCPTimeoutRetransmissions > 0 {
			printSimpleTableRow("TCP Retransmits (total/fast/timeout)", fmt.Sprintf("%d / %d / %d", result.TCPTotalRetransmissions, result.TCPFastRetransmissions, result.TCPTimeoutRetransmissions))
		}

		if len(result.SuitabilityUnloaded) > 0 && len(result.SuitabilityLoaded) > 0 {
			keys := []string{"web", "audio", "video_conf", "4k", "gaming"}
			for _, k := range keys {
				var sUnloaded string
				var sLoaded string
				if v, ok := result.SuitabilityUnloaded[k]; ok {
					sUnloaded = v
				}
				if v, ok := result.SuitabilityLoaded[k]; ok {
					sLoaded = v
				}
				label := strings.ToUpper(strings.ReplaceAll(k, "_", " "))
				printSimpleTableRow(label, sUnloaded+"/"+sLoaded)
			}
		}
	}

	fmt.Println("└──────────────────────────┴─────────────────────────────────────────────────────────┘")
}

func printDNSGroupedResults(results []TestResult) {
	fmt.Println("┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                          DNS TEST RESULTS                                               │")
	fmt.Println("├──────────────────────────┬──────────────────────────────────────────────────────────────────────────────┤")
	fmt.Println("│ Metric                   │                              Value                                           │")
	fmt.Println("├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────┤")

	if len(results) > 0 {
		result := results[0]
		printSimpleTableRow("Queries Sent", fmt.Sprintf("%d", result.PacketsSent))
		printSimpleTableRow("Successful Queries", fmt.Sprintf("%d", result.PacketsReceived))
		if result.PacketLoss > 0 {
			printSimpleTableRow("Query Failure Rate (%)", fmt.Sprintf("%.2f", result.PacketLoss))
		}
		if result.MeanLatency > 0 {
			printSimpleTableRow("Min Response Time (ms)", fmt.Sprintf("%.2f", result.MinLatency))
			printSimpleTableRow("Mean Response Time (ms)", fmt.Sprintf("%.2f", result.MeanLatency))
			printSimpleTableRow("Max Response Time (ms)", fmt.Sprintf("%.2f", result.MaxLatency))
		}
	}

	fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────┘")
}

func printHTTPGroupedResults(results []TestResult) {
	fmt.Println("┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                         HTTP TEST RESULTS                                               │")
	fmt.Println("├──────────────────────────┬──────────────────────────────────────────────────────────────────────────────┤")
	fmt.Println("│ Metric                   │                              Value                                           │")
	fmt.Println("├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────┤")

	if len(results) > 0 {
		result := results[0]
		printSimpleTableRow("Requests Sent", fmt.Sprintf("%d", result.PacketsSent))
		printSimpleTableRow("Successful Requests", fmt.Sprintf("%d", result.PacketsReceived))
		if result.PacketLoss > 0 {
			printSimpleTableRow("Request Failure Rate (%)", fmt.Sprintf("%.2f", result.PacketLoss))
		}
		if result.MeanLatency > 0 {
			printSimpleTableRow("Min Response Time (ms)", fmt.Sprintf("%.2f", result.MinLatency))
			printSimpleTableRow("Mean Response Time (ms)", fmt.Sprintf("%.2f", result.MeanLatency))
			printSimpleTableRow("Max Response Time (ms)", fmt.Sprintf("%.2f", result.MaxLatency))
		}
		if result.MeanThroughput > 0 {
			printSimpleTableRow("Average Throughput (Mbps)", fmt.Sprintf("%.2f", result.MeanThroughput))
		}
	}

	fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────┘")
}

func printQoSGroupedResults(results []TestResult) {
	fmt.Println("┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                          QoS TEST RESULTS                                               │")
	fmt.Println("├──────────────────────────┬──────────────────────────────────────────────────────────────────────────────┤")
	fmt.Println("│ Metric                   │                              Value                                           │")
	fmt.Println("├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────┤")

	if len(results) > 0 {
		result := results[0]

		if result.DSCPSent >= 0 {
			printSimpleTableRow("DSCP Sent", fmt.Sprintf("%d", result.DSCPSent))
		}

		if result.DSCPReceived >= 0 {
			printSimpleTableRow("DSCP Received", fmt.Sprintf("%d", result.DSCPReceived))
		}

		printSimpleTableRow("DSCP Status", func() string {
			if result.DSCPSent >= 0 && result.DSCPReceived >= 0 {
				if result.DSCPNotMarked {
					return "Not marked by this host"
				}
				if result.DSCPRemarked {
					return "Remarked"
				}
				return "Unchanged"
			}
			return "Unknown"
		}())

		printSimpleTableRow("Throughput (Mbps)", fmt.Sprintf("%.2f", result.MeanThroughput))

		if result.PacketLoss > 0 {
			printSimpleTableRow("Packet Loss (%)", fmt.Sprintf("%.2f", result.PacketLoss))
		}

		if result.ECNECT0+result.ECNECT1+result.ECNCE > 0 {
			printSimpleTableRow("ECN (ECT0/ECT1/CE)", fmt.Sprintf("%d / %d / %d", result.ECNECT0, result.ECNECT1, result.ECNCE))
		}
		if len(result.DSCPHistogram) > 0 {
			printSimpleTableRow("DSCP (top)", formatTopDSCP(result.DSCPHistogram, 8))
		}
	}

	fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────┘")
}

func printMTUGroupedResults(results []TestResult) {
	fmt.Println("┌─────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                          MTU DISCOVERY RESULTS                                          │")
	fmt.Println("├──────────────────────────┬──────────────────────────────────────────────────────────────────────────────┤")
	fmt.Println("│ Metric                   │                              Value                                           │")
	fmt.Println("├──────────────────────────┼──────────────────────────────────────────────────────────────────────────────┤")

	if len(results) > 0 {
		result := results[0]
		printSimpleTableRow("Path MTU (bytes)", fmt.Sprintf("%d", result.MTU))
	}

	fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────┘")
}

// Helper functions
func printTableRow(metric, small, medium, large string) {
	fmt.Printf("│ %-24s │ %-16s │ %-16s │ %-16s │\n", metric, small, medium, large)
}

func printSimpleTableRow(metric, value string) {
	fmt.Printf("│ %-24s │ %-76s │\n", metric, value)
}

func getValueOrDash(value float64) string {
	if value > 0 {
		return fmt.Sprintf("%.1f", value)
	}
	return "-"
}

func getDurationOrDash(value float64) string {
	switch {
	case value <= 0:
		return "-"
	case value < 1:

		return fmt.Sprintf("%.3f", value)
	default:
		return fmt.Sprintf("%.1f", value)
	}
}

func formatTopDSCP(hist map[int]uint64, top int) string {
	type kv struct {
		k int
		v uint64
	}
	var arr []kv
	for k, v := range hist {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v == arr[j].v {
			return arr[i].k < arr[j].k
		}
		return arr[i].v > arr[j].v
	})
	if top > len(arr) {
		top = len(arr)
	}
	var parts []string
	for i := 0; i < top; i++ {
		parts = append(parts, fmt.Sprintf("%d:%d", arr[i].k, arr[i].v))
	}
	return strings.Join(parts, ", ")
}

func getBytesOrDash(value int64) string {
	if value > 0 {
		return FormatBytes(value)
	}
	return "-"
}

// hasTCPSendBufferInfo reports whether any column has a TCP send buffer to
// show, so the row is left out entirely rather than shown as a row of dashes
// when the socket owner could not read it back from the OS.
func hasTCPSendBufferInfo(cols []resultColumn) bool {
	return anyColumn(cols, func(r TestResult) bool { return r.TCPSendBufferKB > 0 })
}

// formatTCPSendBuffer renders a TCP send buffer size, flagging one nobody
// asked for (--tcp-buffer left unset) as a default so a reader does not
// mistake the kernel's own choice for a requested value. An upload column
// shows the client's socket, a download column the server's, hence the
// different wording.
func formatTCPSendBuffer(c resultColumn) string {
	r := c.R
	if r.TCPSendBufferKB <= 0 {
		return "-"
	}
	if r.TCPSendBufferIsOSDefault {
		if c.Dir == DirectionDownload {
			return fmt.Sprintf("%d (server default)", r.TCPSendBufferKB)
		}
		return fmt.Sprintf("%d (OS default)", r.TCPSendBufferKB)
	}
	return fmt.Sprintf("%d", r.TCPSendBufferKB)
}

func getPacketsOrDash(value int64) string {
	if value > 0 {
		return fmt.Sprintf("%d", value)
	}
	return "-"
}

func getPacketLossOrDash(value float64) string {
	if value > 0 {
		return fmt.Sprintf("%.3f", value)
	}
	return "-"
}

func getTTFBOrDash(value float64) string {
	if value > 0 {
		return fmt.Sprintf("%.1f", value)
	}
	return "-"
}

func getLatencyOrDash(value float64) string {
	if value > 0 {
		return fmt.Sprintf("%.1f", value)
	}
	return "-"
}

func getJitterOrDash(value float64) string {
	if value > 0 {
		return fmt.Sprintf("%.1f", value)
	}
	return "-"
}

func getAverageSpeedOrDash(bytesTransferred int64, duration float64) string {
	if bytesTransferred > 0 && duration > 0 {
		return FormatThroughputDual(bytesTransferred, duration)
	}
	return "-"
}

// TableRow represents a single row in the table with a metric name and data columns
type TableRow struct {
	Metric string
	Data   []string
}

// DisplayTable creates a formatted CLI table with the given title, headers, and rows
func DisplayTable(title string, headers []string, rows []TableRow) {
	if len(headers) == 0 {
		return
	}

	colWidths := make([]int, len(headers))

	for i, header := range headers {
		colWidths[i] = utf8.RuneCountInString(header)
	}

	maxMetricWidth := 0
	for _, row := range rows {
		metricLen := utf8.RuneCountInString(row.Metric)
		if metricLen > maxMetricWidth {
			maxMetricWidth = metricLen
		}
	}
	colWidths[0] = maxMetricWidth

	for _, row := range rows {
		for i, data := range row.Data {
			colIndex := i + 1
			if colIndex < len(colWidths) {
				dataLen := utf8.RuneCountInString(data)
				if dataLen > colWidths[colIndex] {
					colWidths[colIndex] = dataLen
				}
			}
		}
	}

	for i := range colWidths {
		colWidths[i] += 3
	}

	totalWidth := 0
	for _, width := range colWidths {
		totalWidth += width
	}
	totalWidth += len(headers) - 1

	titleWidth := utf8.RuneCountInString(title) + 4
	if totalWidth < titleWidth && len(colWidths) > 0 {
		colWidths[len(colWidths)-1] += titleWidth - totalWidth
		totalWidth = titleWidth
	}

	fmt.Println(strings.Repeat("┌", 1) + strings.Repeat("─", totalWidth) + strings.Repeat("┐", 1))
	titlePadding := (totalWidth - utf8.RuneCountInString(title)) / 2
	if titlePadding < 0 {
		titlePadding = 0
	}
	rightPadding := totalWidth - titlePadding - utf8.RuneCountInString(title)
	if rightPadding < 0 {
		rightPadding = 0
	}
	fmt.Printf("│%s%s%s│\n",
		strings.Repeat(" ", titlePadding),
		title,
		strings.Repeat(" ", rightPadding))

	fmt.Print("├")
	for i := range headers {
		fmt.Printf("%s", strings.Repeat("─", colWidths[i]))
		if i < len(headers)-1 {
			fmt.Print("┬")
		}
	}
	fmt.Println("┤")

	fmt.Print("│")
	for i, header := range headers {
		switch {
		case i == 0:

			fmt.Printf(" %-*s │", colWidths[i]-2, header)

		default:

			fmt.Printf(" %*s │", colWidths[i]-2, header)
		}
	}
	fmt.Println()

	fmt.Print("├")
	for i := range headers {
		fmt.Printf("%s", strings.Repeat("─", colWidths[i]))
		if i < len(headers)-1 {
			fmt.Print("┼")
		}
	}
	fmt.Println("┤")

	for _, row := range rows {
		fmt.Print("│")

		fmt.Printf(" %-*s │", colWidths[0]-2, row.Metric)

		for i := 1; i < len(headers); i++ {
			data := ""
			if i-1 < len(row.Data) {
				data = row.Data[i-1]
			}
			fmt.Printf(" %*s │", colWidths[i]-2, data)
		}
		fmt.Println()
	}

	fmt.Print("└")
	for i := range headers {
		fmt.Printf("%s", strings.Repeat("─", colWidths[i]))
		if i < len(headers)-1 {
			fmt.Print("┴")
		}
	}
	fmt.Println("┘")
}

// DisplayUDPResults creates a formatted table for UDP test results
func DisplayUDPResults(results []TestResult) {
	if len(results) == 0 {
		return
	}

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	colHeaders, cols, anyDown := directionColumns(resultsBySize)
	headers := append([]string{"Metric"}, colHeaders...)

	createDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getValueOrDash(getValue(*c.R)) })
	}
	createLossDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getPacketLossOrDash(getValue(*c.R)) })
	}
	createCountDataArray := func(getValue func(TestResult) int64) []string {
		return columnCells(cols, func(c resultColumn) string { return formatPacketCount(getValue(*c.R)) })
	}

	createDurationDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getDurationOrDash(getValue(*c.R)) })
	}

	// Create rows
	var rows []TableRow

	rows = append(rows, TableRow{
		Metric: "Min Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MinThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Avg Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MeanThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Max Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MaxThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Min Latency (ms)",
		Data:   createDurationDataArray(func(r TestResult) float64 { return r.MinLatency }),
	})

	rows = append(rows, TableRow{
		Metric: "Avg Latency (ms)",
		Data:   createDurationDataArray(func(r TestResult) float64 { return r.MeanLatency }),
	})

	rows = append(rows, TableRow{
		Metric: "Max Latency (ms)",
		Data:   createDurationDataArray(func(r TestResult) float64 { return r.MaxLatency }),
	})

	rows = append(rows, TableRow{
		Metric: "Packet Loss (%)",

		Data: createLossDataArray(func(r TestResult) float64 { return r.PacketLoss }),
	})

	rows = append(rows, TableRow{
		Metric: "Never Arrived (pkts)",
		Data:   createCountDataArray(func(r TestResult) int64 { return r.PacketsLost }),
	})

	rows = append(rows, TableRow{
		Metric: "Out of Order (pkts)",
		Data:   createCountDataArray(func(r TestResult) int64 { return r.PacketsReordered }),
	})

	rows = append(rows, TableRow{
		Metric: "Corrupt (pkts)",
		Data:   createCountDataArray(func(r TestResult) int64 { return r.PayloadCorrupted }),
	})

	rows = append(rows, TableRow{
		Metric: "Jitter (ms)",
		Data:   createDurationDataArray(func(r TestResult) float64 { return r.MeanJitter }),
	})

	DisplayTable("UDP TEST RESULTS", headers, rows)
	printDirectionNotes(cols, anyDown)
}

// formatPacketCount renders a loss-bucket count verbatim, including a real
// zero: the buckets are shown on every run, so 0 must read as "0" rather
// than the "-" that would otherwise read as "not measured".
func formatPacketCount(n int64) string {
	return fmt.Sprintf("%d", n)
}

// DisplayTCPResults creates a formatted table for TCP test results
// Table titles for the TCP family of results.
const (
	tcpTableTitle         = "TCP TEST RESULTS"
	tcpFastOpenTableTitle = "TCP FAST OPEN TEST RESULTS"
	tlsFastOpenTableTitle = "TLS FAST OPEN TEST RESULTS"
)

func DisplayTCPResults(results []TestResult) {
	displayTCPResultsTitled(tcpTableTitle, results)
}

// displayTCPResultsTitled renders the per-size TCP metrics table under the
// given title; it is shared by the plain TCP, TCP Fast Open and TLS Fast
// Open result groups.
func displayTCPResultsTitled(title string, results []TestResult) {
	if len(results) == 0 {
		return
	}

	resultsBySize := make(map[TestSize]TestResult)
	for _, result := range results {
		resultsBySize[result.Size] = result
	}

	colHeaders, cols, anyDown := directionColumns(resultsBySize)
	headers := append([]string{"Metric"}, colHeaders...)

	createDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getValueOrDash(getValue(*c.R)) })
	}

	createDurationDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getDurationOrDash(getValue(*c.R)) })
	}

	createTTFBDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getTTFBOrDash(getValue(*c.R)) })
	}

	// Create rows
	var rows []TableRow

	rows = append(rows, TableRow{
		Metric: "Min Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MinThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Avg Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MeanThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Max Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MaxThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Duration (s)",
		Data:   createDurationDataArray(func(r TestResult) float64 { return r.Duration }),
	})

	if hasTCPSendBufferInfo(cols) {
		rows = append(rows, TableRow{
			Metric: "TCP Send Buffer (KB)",
			Data:   columnCells(cols, formatTCPSendBuffer),
		})
	}

	showCongestion := hasCongestionInfo(cols)
	if showCongestion {
		rows = append(rows, congestionRow(cols))
	}

	rows = append(rows, TableRow{
		Metric: "Data Transferred",
		Data:   columnCells(cols, func(c resultColumn) string { return getBytesOrDash(transferredBytes(c)) }),
	})

	rows = append(rows, TableRow{
		Metric: "Average Speed",
		Data: columnCells(cols, func(c resultColumn) string {
			return getAverageSpeedOrDash(transferredBytes(c), c.R.Duration)
		}),
	})

	rows = append(rows, TableRow{
		Metric: "Time to First Byte (ms)",
		Data:   createTTFBDataArray(func(r TestResult) float64 { return r.TimeToFirstByte }),
	})

	if anyColumn(cols, HasFastOpenInfo) {
		rows = append(rows, TableRow{
			Metric: "Fast Open",
			Data: columnCells(cols, func(c resultColumn) string {
				if c.Dir == DirectionDownload {
					return "-"
				}
				return FastOpenStatus(*c.R)
			}),
		})
	}

	DisplayTable(title, headers, rows)
	printDirectionNotes(cols, anyDown)
	if showCongestion {
		printCongestionNotes(cols, anyDown, "")
	}

	if len(results) > 0 {
		r := results[0]
		if r.ECNECT0+r.ECNECT1+r.ECNCE > 0 {
			fmt.Printf("ECN (ECT0/ECT1/CE): %d / %d / %d\n", r.ECNECT0, r.ECNECT1, r.ECNCE)
		}
		if len(r.DSCPHistogram) > 0 {
			fmt.Printf("DSCP (top): %s\n", formatTopDSCP(r.DSCPHistogram, 5))
		}
	}
}

// HasFastOpenInfo reports whether a TCP/TLS result has a Fast Open
// outcome to show: some stream dialled with TCP Fast Open.
func HasFastOpenInfo(r TestResult) bool {
	return r.FastOpenStreams > 0 || r.FastOpenAttempted
}

// FastOpenStatus renders a TCP/TLS result's Fast Open outcome for the
// result tables (CLI and TUI): "STALLED s/n" when streams whose SYN data
// was accepted then stalled (the middlebox signature the detector reports),
// "used k/n" when the kernel confirmed SYN data on k of the n streams that
// tried, "not used (<reason>) 0/n" when none carried data (reason is the
// kernel's tcpi_fastopen_client_fail, e.g. cookie-unavailable on the first
// contact or when a box strips the option), and "n/a (platform)" when the
// client could not read the verdict. "-" when no stream tried.
func FastOpenStatus(r TestResult) string {
	if !HasFastOpenInfo(r) {
		return "-"
	}
	n := r.FastOpenStreams
	if n == 0 {
		n = r.Parallel
		if n <= 0 {
			n = 1
		}
	}
	if r.FastOpenStalledStreams > 0 {
		return fmt.Sprintf("STALLED %d/%d", r.FastOpenStalledStreams, n)
	}
	if r.FastOpenUsedStreams > 0 {
		return fmt.Sprintf("used %d/%d", r.FastOpenUsedStreams, n)
	}

	var attempted, known int
	fail := FastOpenFailNone
	for _, d := range r.TCPStreams {
		if !d.FastOpenAttempted {
			continue
		}
		attempted++
		if d.SYNData != nil {
			known++
		}
		if fail == FastOpenFailNone && d.FastOpenClientFail != FastOpenFailNone {
			fail = d.FastOpenClientFail
		}
	}
	switch {
	case attempted > 0 && known == 0:
		return "n/a (platform)"
	case attempted == 0 && len(r.TCPStreams) == 0:

		if r.FastOpenSuccessful {
			return "used"
		}
		return "not used"
	case fail != FastOpenFailNone:
		return fmt.Sprintf("not used (%s) 0/%d", fail, n)
	}
	return fmt.Sprintf("not used 0/%d", n)
}

// DisplayQUICResults creates a formatted table for QUIC test results
func DisplayQUICResults(results []TestResult) {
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

	DisplayTable("QUIC TEST RESULTS", headers, rows)
	printDirectionNotes(cols, anyDown)
	if showCongestion {
		printCongestionNotes(cols, anyDown, "QUIC")
	}

	printECNAndDSCP(results)
}

// quicMetricRows builds the throughput, latency and jitter rows shared by
// the QUIC and MP-QUIC tables (the framed QUIC protocol measures the same
// figures over either library).
func quicMetricRows(cols []resultColumn) []TableRow {
	createDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getValueOrDash(getValue(*c.R)) })
	}

	createLatencyDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getLatencyOrDash(getValue(*c.R)) })
	}

	createJitterDataArray := func(getValue func(TestResult) float64) []string {
		return columnCells(cols, func(c resultColumn) string { return getJitterOrDash(getValue(*c.R)) })
	}

	// Create rows
	var rows []TableRow

	rows = append(rows, TableRow{
		Metric: "Min Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MinThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Avg Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MeanThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Max Throughput (Mbps)",
		Data:   createDataArray(func(r TestResult) float64 { return r.MaxThroughput }),
	})

	rows = append(rows, TableRow{
		Metric: "Min Latency (ms)",
		Data:   createLatencyDataArray(func(r TestResult) float64 { return r.MinLatency }),
	})

	rows = append(rows, TableRow{
		Metric: "Avg Latency (ms)",
		Data:   createLatencyDataArray(func(r TestResult) float64 { return r.MeanLatency }),
	})

	rows = append(rows, TableRow{
		Metric: "Max Latency (ms)",
		Data:   createLatencyDataArray(func(r TestResult) float64 { return r.MaxLatency }),
	})

	rows = append(rows, TableRow{
		Metric: "Min Jitter (ms)",
		Data:   createJitterDataArray(func(r TestResult) float64 { return r.MinJitter }),
	})

	rows = append(rows, TableRow{
		Metric: "Avg Jitter (ms)",
		Data:   createJitterDataArray(func(r TestResult) float64 { return r.MeanJitter }),
	})

	rows = append(rows, TableRow{
		Metric: "Max Jitter (ms)",
		Data:   createJitterDataArray(func(r TestResult) float64 { return r.MaxJitter }),
	})
	return rows
}

// printECNAndDSCP prints the ECN and DSCP lines of a result group when it
// carries them (they are global, not per test size).
func printECNAndDSCP(results []TestResult) {
	if len(results) > 0 {
		r := results[0]
		if r.ECNECT0+r.ECNECT1+r.ECNCE > 0 {
			fmt.Printf("ECN (ECT0/ECT1/CE): %d / %d / %d\n", r.ECNECT0, r.ECNECT1, r.ECNCE)
		}
		if len(r.DSCPHistogram) > 0 {
			fmt.Printf("DSCP (top): %s\n", formatTopDSCP(r.DSCPHistogram, 5))
		}
	}
}

// DisplayDNSResults creates a formatted table for DNS test results
func DisplayDNSResults(results []TestResult) {
	if len(results) == 0 {
		return
	}

	result := results[0]

	headers := []string{"Metric", "Value"}
	var rows []TableRow

	rows = append(rows, TableRow{
		Metric: "Queries Sent",
		Data:   []string{fmt.Sprintf("%d", result.PacketsSent)},
	})

	rows = append(rows, TableRow{
		Metric: "Successful Queries",
		Data:   []string{fmt.Sprintf("%d", result.PacketsReceived)},
	})

	if result.PacketLoss > 0 {
		rows = append(rows, TableRow{
			Metric: "Query Failure Rate (%)",
			Data:   []string{fmt.Sprintf("%.2f", result.PacketLoss)},
		})
	}

	if result.MeanLatency > 0 {
		rows = append(rows, TableRow{
			Metric: "Min Response Time (ms)",
			Data:   []string{fmt.Sprintf("%.2f", result.MinLatency)},
		})

		rows = append(rows, TableRow{
			Metric: "Mean Response Time (ms)",
			Data:   []string{fmt.Sprintf("%.2f", result.MeanLatency)},
		})

		rows = append(rows, TableRow{
			Metric: "Max Response Time (ms)",
			Data:   []string{fmt.Sprintf("%.2f", result.MaxLatency)},
		})
	}

	DisplayTable("DNS TEST RESULTS", headers, rows)
}

// DisplayHTTPResults creates a formatted table for HTTP test results
func DisplayHTTPResults(results []TestResult) {
	if len(results) == 0 {
		return
	}

	result := results[0]

	headers := []string{"Metric", "Value"}
	var rows []TableRow

	rows = append(rows, TableRow{
		Metric: "Requests Sent",
		Data:   []string{fmt.Sprintf("%d", result.PacketsSent)},
	})

	rows = append(rows, TableRow{
		Metric: "Successful Requests",
		Data:   []string{fmt.Sprintf("%d", result.PacketsReceived)},
	})

	if result.PacketLoss > 0 {
		rows = append(rows, TableRow{
			Metric: "Request Failure Rate (%)",
			Data:   []string{fmt.Sprintf("%.2f", result.PacketLoss)},
		})
	}

	if result.MeanLatency > 0 {
		rows = append(rows, TableRow{
			Metric: "Min Response Time (ms)",
			Data:   []string{fmt.Sprintf("%.2f", result.MinLatency)},
		})

		rows = append(rows, TableRow{
			Metric: "Mean Response Time (ms)",
			Data:   []string{fmt.Sprintf("%.2f", result.MeanLatency)},
		})

		rows = append(rows, TableRow{
			Metric: "Max Response Time (ms)",
			Data:   []string{fmt.Sprintf("%.2f", result.MaxLatency)},
		})
	}

	if result.MeanThroughput > 0 {
		rows = append(rows, TableRow{
			Metric: "Average Throughput (Mbps)",
			Data:   []string{fmt.Sprintf("%.2f", result.MeanThroughput)},
		})
	}

	DisplayTable("HTTP TEST RESULTS", headers, rows)
}

// DisplayQoSResults creates a formatted table for QoS test results
func DisplayQoSResults(results []TestResult) {
	if len(results) == 0 {
		return
	}

	result := results[0]

	headers := []string{"Metric", "Value"}

	burst, hasBurst := result.QoSResults["burst"].(map[string]interface{})
	burstErr, hasBurstErr := result.QoSResults["burst_error"].(string)

	var rows []TableRow

	switch {
	case hasBurst:

		rows = append(rows, TableRow{
			Metric: "DSCP Values Tested",
			Data:   []string{burstTestedCountLabel(result.QoSResults)},
		})
		rows = append(rows, TableRow{
			Metric: "Packets Echoed",
			Data:   []string{fmt.Sprintf("%d / %d", burstNumber(burst, "packets_received"), burstNumber(burst, "packets_sent"))},
		})
		switch {
		case len(extractDSCPMatchStats(result.QoSResults)) == 0:

			reason := "missing (no per-DSCP data)"
			if state, ok := extractServerReport(result.QoSResults); ok && state == ServerReportUnavailable {
				reason = "not received (transport failure)"
			}
			rows = append(rows, TableRow{
				Metric: "Server Match Report",
				Data:   []string{reason},
			})
			rows = append(rows, TableRow{
				Metric: "All DSCPs Matched",
				Data:   []string{"unknown"},
			})

		default:
			allMatched := "unknown"
			if matched, ok := extractAllMatched(result.QoSResults); ok {
				switch {
				case matched:
					allMatched = "yes"

				default:
					allMatched = "no"
					if n := dscpNotMarkedCount(result.QoSResults); n > 0 {
						allMatched = fmt.Sprintf("no, %d not marked by this host", n)
					}
				}
			}
			rows = append(rows, TableRow{
				Metric: "All DSCPs Matched",
				Data:   []string{allMatched},
			})
		}
		rows = append(rows, TableRow{
			Metric: "Throughput (Mbps)",
			Data:   []string{fmt.Sprintf("%.2f", result.MeanThroughput)},
		})
	case hasBurstErr:
		rows = append(rows, TableRow{
			Metric: "Burst Test Failed",
			Data:   []string{burstErr},
		})
	default:
		if result.DSCPSent >= 0 {
			rows = append(rows, TableRow{
				Metric: "DSCP Sent",
				Data:   []string{fmt.Sprintf("%d", result.DSCPSent)},
			})
		}

		if result.DSCPReceived >= 0 {
			rows = append(rows, TableRow{
				Metric: "DSCP Received",
				Data:   []string{fmt.Sprintf("%d", result.DSCPReceived)},
			})
		}

		rows = append(rows, TableRow{
			Metric: "DSCP Status",
			Data: []string{func() string {
				if result.DSCPSent >= 0 && result.DSCPReceived >= 0 {
					if result.DSCPNotMarked {
						return "Not marked by this host"
					}
					if result.DSCPRemarked {
						return "Remarked"
					}
					return "Unchanged"
				}
				return "Unknown"
			}()},
		})

		rows = append(rows, TableRow{
			Metric: "Throughput (Mbps)",
			Data:   []string{fmt.Sprintf("%.2f", result.MeanThroughput)},
		})
	}

	if result.PacketLoss > 0 {
		rows = append(rows, TableRow{
			Metric: "Packet Loss (%)",
			Data:   []string{fmt.Sprintf("%.2f", result.PacketLoss)},
		})
	}

	if result.ECNECT0+result.ECNECT1+result.ECNCE > 0 {
		rows = append(rows, TableRow{
			Metric: "ECN (ECT0/ECT1/CE)",
			Data:   []string{fmt.Sprintf("%d / %d / %d", result.ECNECT0, result.ECNECT1, result.ECNCE)},
		})
	}

	if len(result.DSCPHistogram) > 0 {
		rows = append(rows, TableRow{
			Metric: "DSCP (top)",
			Data:   []string{formatTopDSCP(result.DSCPHistogram, 8)},
		})
	}

	DisplayTable("QoS TEST RESULTS", headers, rows)
}

// burstTestedCountLabel reports how many DSCP values the burst payload carries
// per-value wire statistics for. Without those statistics the tested set is
// not carried in the payload, so the count is reported as unknown rather than
// guessed from the configured DSCP table.
func burstTestedCountLabel(qosResults map[string]interface{}) string {
	if stats := extractDSCPMatchStats(qosResults); len(stats) > 0 {
		return fmt.Sprintf("%d", len(stats))
	}
	return "unknown"
}

// burstNumber reads an integer counter from the burst payload defensively:
// counters are ints in-process but may surface as float64 (or another JSON
// number form) after a decode; an absent or non-numeric entry yields 0.
func burstNumber(burst map[string]interface{}, key string) int {
	switch n := burst[key].(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		if v, err := n.Int64(); err == nil {
			return int(v)
		}
	}
	return 0
}

// DisplayMTUResults creates a formatted table for MTU discovery results
func DisplayMTUResults(results []TestResult) {
	if len(results) == 0 {
		return
	}

	result := results[0]

	headers := []string{"Metric", "Value"}
	var rows []TableRow

	rows = append(rows, TableRow{
		Metric: "Path MTU (bytes)",
		Data:   []string{fmt.Sprintf("%d", result.MTU)},
	})

	DisplayTable("MTU DISCOVERY RESULTS", headers, rows)
}

// DisplayBufferbloatResults creates a formatted table for Bufferbloat test results
func DisplayBufferbloatResults(results []TestResult) {
	if len(results) == 0 {
		return
	}

	result := results[0]

	headers := []string{"Metric", "Unloaded", "Downlink Loaded", "Uplink Loaded"}
	var rows []TableRow

	{
		b := result.BaselineLatencyMs
		dld := "-"
		dll := "-"
		uld := "-"
		ull := "-"
		switch {
		case result.DownlinkLoadedLatencyMs > 0 && b > 0:
			dld = fmt.Sprintf("%.2f", result.DownlinkLoadedLatencyMs-b)
			dll = fmt.Sprintf("%.2f", result.DownlinkLoadedLatencyMs)

		case result.DownlinkLoadedLatencyMs > 0:
			dll = fmt.Sprintf("%.2f", result.DownlinkLoadedLatencyMs)
		}
		switch {
		case result.LoadedUplinkLatencyMs > 0 && b > 0:
			uld = fmt.Sprintf("%.2f", result.LoadedUplinkLatencyMs-b)
			ull = fmt.Sprintf("%.2f", result.LoadedUplinkLatencyMs)

		case result.LoadedUplinkLatencyMs > 0:
			ull = fmt.Sprintf("%.2f", result.LoadedUplinkLatencyMs)
		}
		base := "-"
		if b > 0 {
			base = fmt.Sprintf("%.2f", b)
		}
		rows = append(rows, TableRow{
			Metric: "Latency (ms)",

			Data: []string{base, dll, ull},
		})
		rows = append(rows, TableRow{
			Metric: "Bufferbloat (ms)",

			Data: []string{"-", dld, uld},
		})
	}

	if result.LoadedThroughputDownlinkMbps > 0 || result.LoadedThroughputUplinkMbps > 0 || result.BytesSent > 0 {
		rows = append(rows, TableRow{
			Metric: "Throughput (Mbps)",
			Data:   []string{"-", fmt.Sprintf("%.2f", result.LoadedThroughputDownlinkMbps), fmt.Sprintf("%.2f", result.LoadedThroughputUplinkMbps)},
		})
	}

	rows = append(rows, TableRow{
		Metric: "Packet Loss (%)",
		Data:   []string{getPacketLossOrDash(result.BaselineLossPct), getPacketLossOrDash(result.DownlinkLoadedLossPct), getPacketLossOrDash(result.PacketLoss)},
	})

	if row, ok := bufferbloatCongestionRow(result); ok {
		rows = append(rows, row)
	}

	if len(result.SuitabilityUnloaded) > 0 && len(result.SuitabilityLoaded) > 0 {
		keys := []string{"web", "audio", "video_conf", "4k", "gaming"}
		verdict := func(m map[string]string, k string) string {
			if v, ok := m[k]; ok {
				return v
			}
			return "-"
		}

		downlink, uplink := result.SuitabilityLoadedDownlink, result.SuitabilityLoadedUplink
		if len(downlink) == 0 && len(uplink) == 0 {
			uplink = result.SuitabilityLoaded
		}
		for _, k := range keys {
			label := strings.ToUpper(strings.ReplaceAll(k, "_", " "))
			rows = append(rows, TableRow{
				Metric: label,
				Data:   []string{verdict(result.SuitabilityUnloaded, k), verdict(downlink, k), verdict(uplink, k)},
			})
		}
	}

	DisplayTable("BUFFERBLOAT TEST RESULTS", headers, rows)
}
