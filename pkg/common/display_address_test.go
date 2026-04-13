package common

import (
	"strings"
	"testing"
)

// Dual-stack results must retain both address families in the per-size
// tables.
func TestPrintGroupedResultsKeepsBothAddressFamilies(t *testing.T) {
	dl := func(mean float64) *TestResult {
		return &TestResult{Type: TCPTest, Direction: DirectionDownload, Size: LargeTest, MeanThroughput: mean}
	}
	results := []TestResult{
		{Type: TCPTest, Address: "192.0.2.1", Size: LargeTest, MeanThroughput: 111, Download: dl(555)},
		{Type: TCPTest, Address: "2001:db8::1", Size: LargeTest, MeanThroughput: 222, Download: dl(666)},
		{Type: UDPTest, Address: "192.0.2.1", Size: LargeTest, MeanThroughput: 333, PacketsSent: 10, Download: dl(777)},
		{Type: UDPTest, Address: "2001:db8::1", Size: LargeTest, MeanThroughput: 444, PacketsSent: 10, Download: dl(888)},
	}
	out := captureStdoutOf(t, func() { PrintGroupedResults(GroupResultsByType(results)) })
	for _, want := range []string{"Server address: 192.0.2.1", "Server address: 2001:db8::1", "111.0", "222.0", "333.0", "444.0", "555.0", "666.0", "777.0", "888.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
	if strings.Count(out, "TCP TEST RESULTS") != 2 {
		t.Errorf("expected one TCP table per address, got %d", strings.Count(out, "TCP TEST RESULTS"))
	}

	if strings.Count(out, "Large Up (") != 4 || strings.Count(out, "Large Down (") != 4 || strings.Count(out, directionsFooter) != 4 {
		t.Errorf("expected 4 Up/Down column pairs and 4 footers:\n%s", out)
	}

	single := captureStdoutOf(t, func() { PrintGroupedResults(GroupResultsByType(results[:1])) })
	if strings.Contains(single, "Server address:") {
		t.Errorf("single-address output must not carry an address label:\n%s", single)
	}
}

func TestSplitByAddressPreservesOrder(t *testing.T) {
	groups := splitByAddress([]TestResult{{Address: "b"}, {Address: "a"}, {Address: "b"}, {Address: ""}})
	if len(groups) != 3 || groups[0].Address != "b" || groups[1].Address != "a" || groups[2].Address != "" {
		t.Fatalf("groups = %+v", groups)
	}
	if len(groups[0].Results) != 2 {
		t.Fatalf("address b should hold 2 results, got %d", len(groups[0].Results))
	}
}
