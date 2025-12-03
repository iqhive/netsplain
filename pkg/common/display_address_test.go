package common

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// Render both address families for each test size.
func TestPrintGroupedResultsKeepsBothAddressFamilies(t *testing.T) {
	results := []TestResult{
		{Type: TCPTest, Address: "192.0.2.1", Size: LargeTest, MeanThroughput: 111},
		{Type: TCPTest, Address: "2001:db8::1", Size: LargeTest, MeanThroughput: 222},
		{Type: UDPTest, Address: "192.0.2.1", Size: LargeTest, MeanThroughput: 333, PacketsSent: 10},
		{Type: UDPTest, Address: "2001:db8::1", Size: LargeTest, MeanThroughput: 444, PacketsSent: 10},
	}
	out := captureStdoutOf(t, func() { PrintGroupedResults(GroupResultsByType(results)) })
	for _, want := range []string{"Server address: 192.0.2.1", "Server address: 2001:db8::1", "111.0", "222.0", "333.0", "444.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
	if strings.Count(out, "TCP TEST RESULTS") != 2 {
		t.Errorf("expected one TCP table per address, got %d", strings.Count(out, "TCP TEST RESULTS"))
	}

	// Single-address runs stay unlabelled and byte-identical in shape.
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

func captureStdoutOf(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	stdout := os.Stdout
	rw, ww, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	defer rw.Close()
	read := make(chan error, 1)
	go func() {
		_, err := buf.ReadFrom(rw)
		read <- err
	}()
	os.Stdout = ww
	fn()
	os.Stdout = stdout
	if err := ww.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	if err := <-read; err != nil {
		t.Fatalf("read stdout pipe: %v", err)
	}
	return buf.String()
}
