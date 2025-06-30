// Package common defines measurement results, options, and shared utilities.
package common

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const (
	tiocgwinsz = 0x5413
)

type GroupedResults struct {
	TCPResults  []TestResult
	UDPResults  []TestResult
	QUICResults []TestResult
	DNSResults  []TestResult
	HTTPResults []TestResult
	QoSResults  []TestResult
	MTUResults  []TestResult
}

// GroupResultsByType collects measurements for each test type, preserving their input order within each group.
func GroupResultsByType(results []TestResult) GroupedResults {
	grouped := GroupedResults{}

	for _, result := range results {
		switch result.Type {
		case TCPTest:
			grouped.TCPResults = append(grouped.TCPResults, result)
		case UDPTest:
			grouped.UDPResults = append(grouped.UDPResults, result)
		case QUICTest:
			grouped.QUICResults = append(grouped.QUICResults, result)
		case DNSTest:
			grouped.DNSResults = append(grouped.DNSResults, result)
		case HTTPTest:
			grouped.HTTPResults = append(grouped.HTTPResults, result)
		case QoSTest:
			grouped.QoSResults = append(grouped.QoSResults, result)
		case MTUTest:
			grouped.MTUResults = append(grouped.MTUResults, result)
		}
	}

	return grouped
}

// PrintGroupedResults writes the populated measurement groups to standard output.
func PrintGroupedResults(grouped GroupedResults) {
	if len(grouped.TCPResults) > 0 {
		printTCPGroupedResults(grouped.TCPResults)
		fmt.Println()
	}

	if len(grouped.UDPResults) > 0 {
		printUDPGroupedResults(grouped.UDPResults)
		fmt.Println()
	}

	if len(grouped.QUICResults) > 0 {
		printQUICGroupedResults(grouped.QUICResults)
		fmt.Println()
	}

	if len(grouped.DNSResults) > 0 {
		printDNSGroupedResults(grouped.DNSResults)
		fmt.Println()
	}

	if len(grouped.HTTPResults) > 0 {
		printHTTPGroupedResults(grouped.HTTPResults)
		fmt.Println()
	}

	if len(grouped.QoSResults) > 0 {
		printQoSGroupedResults(grouped.QoSResults)
		fmt.Println()
	}

	if len(grouped.MTUResults) > 0 {
		printMTUGroupedResults(grouped.MTUResults)
		fmt.Println()
	}
}

func printTCPGroupedResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                 TCP TEST RESULTS                                        │")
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

	printTableRow("Time to First Byte (ms)",
		getTTFBOrDash(resultsBySize[SmallTest].TimeToFirstByte),
		getTTFBOrDash(resultsBySize[MediumTest].TimeToFirstByte),
		getTTFBOrDash(resultsBySize[LargeTest].TimeToFirstByte))

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┘")
}

func printUDPGroupedResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                 UDP TEST RESULTS                                        │")
	fmt.Println("├──────────────────────────┬──────────────────┬──────────────────┬──────────────────┤")
	fmt.Println("│ Metric                   │  Small (128B)    │  Medium (512B)   │  Large (1470B)   │")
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

	fmt.Println("└──────────────────────────┴──────────────────┴──────────────────┴──────────────────┘")
}

func printQUICGroupedResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                QUIC TEST RESULTS                                        │")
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

func printDNSGroupedResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                          DNS TEST RESULTS                                                   │")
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
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                         HTTP TEST RESULTS                                                   │")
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
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                          QoS TEST RESULTS                                                   │")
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
	}

	fmt.Println("└──────────────────────────┴──────────────────────────────────────────────────────────────────────────────┘")
}

func printMTUGroupedResults(results []TestResult) {
	fmt.Println("┌──────────────────────────────────────────────────────────────────────────────────────────────────────────────┐")
	fmt.Println("│                                          MTU DISCOVERY RESULTS                                              │")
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
	if value > 0 {
		return fmt.Sprintf("%.1f", value)
	}
	return "-"
}

func getBytesOrDash(value int64) string {
	if value > 0 {
		return FormatBytes(value)
	}
	return "-"
}

func getPacketsOrDash(value int64) string {
	if value > 0 {
		return fmt.Sprintf("%d", value)
	}
	return "-"
}

func getPacketLossOrDash(value float64) string {
	if value > 0 {
		return fmt.Sprintf("%.1f", value)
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

func getTotalBytes(results []TestResult) int64 {
	var total int64
	for _, result := range results {
		total += result.BytesSent
	}
	return total
}

func getTotalPacketsSent(results []TestResult) int64 {
	var total int64
	for _, result := range results {
		total += result.PacketsSent
	}
	return total
}

func getTotalPacketsReceived(results []TestResult) int64 {
	var total int64
	for _, result := range results {
		total += result.PacketsReceived
	}
	return total
}

func isTerminal() bool {
	fd := int(os.Stdout.Fd())

	var stat syscall.Stat_t
	err := syscall.Fstat(fd, &stat)
	if err != nil {
		return false
	}

	return (stat.Mode & syscall.S_IFMT) == syscall.S_IFCHR
}

func PrintProgress(progress TestProgress) {
	if !isTerminal() {
		return
	}

	fmt.Printf("\r\033[K")

	termWidth := getTerminalWidth()
	if termWidth < 50 {
		termWidth = 50
	}

	testInfo := fmt.Sprintf("[%s %s]", strings.ToUpper(string(progress.TestType)), strings.ToUpper(string(progress.TestSize)))
	progressPercent := fmt.Sprintf("%.1f%%", progress.Progress)

	var rateInfo string
	if progress.CurrentRate > 0 {
		rateInfo = fmt.Sprintf(" | %.1f Mbps", progress.CurrentRate)
	}

	var dataInfo string
	switch {
	case progress.BytesSent > 0:
		dataInfo = fmt.Sprintf(" | %s", FormatBytes(progress.BytesSent))

	case progress.PacketsSent > 0:
		dataInfo = fmt.Sprintf(" | %d pkts", progress.PacketsSent)
	}

	timeInfo := fmt.Sprintf(" | %.1fs", progress.ElapsedTime)

	fixedTextLen := len(testInfo) + 1 + len(progressPercent) + 1 + len(rateInfo) + len(dataInfo) + len(timeInfo)
	barWidth := termWidth - fixedTextLen - 3

	if barWidth < 10 {
		barWidth = 10
	}

	filled := int(progress.Progress * float64(barWidth) / 100.0)
	if filled > barWidth {
		filled = barWidth
	}
	bar := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)

	fmt.Printf("%s %s %s%s%s%s", testInfo, progressPercent, bar, rateInfo, dataInfo, timeInfo)
}

func ClearProgress() {
	if !isTerminal() {
		return
	}

	fmt.Printf("\r\033[K")
}

func getTerminalWidth() int {
	type winsize struct {
		Row    uint16
		Col    uint16
		Xpixel uint16
		Ypixel uint16
	}

	ws := &winsize{}

	_, _, err := syscall.Syscall(syscall.SYS_IOCTL,
		uintptr(os.Stdout.Fd()),
		tiocgwinsz,
		uintptr(unsafe.Pointer(ws)))

	if err != 0 {
		return 78
	}

	if ws.Col == 0 {
		return 78
	}

	width := int(ws.Col)
	if width > 78 {
		width = 78
	}

	return width
}
