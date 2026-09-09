package ui

import (
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// A result with a download leg renders as two rows, "Large Up" and "Large
// Down", whose Average cells are the two legs' own means; the mean of the
// two never appears. A failed download gets a "failed" row. A one-way
// table keeps its plain row labels.
func TestFormatThroughputTableUpDownRowsNotAveraged(t *testing.T) {
	m := bareModel()
	down := &common.TestResult{Type: common.TCPTest, Direction: common.DirectionDownload, Size: common.LargeTest, MinThroughput: 936.8, MeanThroughput: 940.1, MaxThroughput: 942.3}
	up := common.TestResult{Type: common.TCPTest, Direction: common.DirectionUpload, Size: common.LargeTest, MinThroughput: 941.2, MeanThroughput: 943, MaxThroughput: 945.7, Download: down}

	table := m.formatThroughputTable(common.TCPTest, []common.TestResult{up})
	for _, want := range []string{
		throughputRow("Large Up", 941.2, 943, 945.7, "N/A"),
		throughputRow("Large Down", 936.8, 940.1, 942.3, "N/A"),
	} {
		if !strings.Contains(table, want) {
			t.Errorf("table missing row %q:\n%s", want, table)
		}
	}
	for _, forbidden := range []string{"941.55", "941.5", "941.6", throughputRow("Large", 941.2, 943, 945.7, "N/A")} {
		if strings.Contains(table, forbidden) {
			t.Errorf("table must not contain %q:\n%s", forbidden, table)
		}
	}

	udpDown := &common.TestResult{Type: common.UDPTest, Direction: common.DirectionDownload, Size: common.SmallTest, MeanThroughput: 15, PacketLoss: 0.25, PacketsLost: 1}
	udp := common.TestResult{Type: common.UDPTest, Size: common.SmallTest, MeanThroughput: 20, PacketLoss: 0.1, PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 2, Download: udpDown}
	udpTable := m.formatThroughputTable(common.UDPTest, []common.TestResult{udp})
	for _, want := range []string{udpThroughputRow("Small Up", 20, 20, 20, "0.10", 3, 1, 2), udpThroughputRow("Small Down", 15, 15, 15, "0.25", 1, 0, 0)} {
		if !strings.Contains(udpTable, want) {
			t.Errorf("udp table missing row %q:\n%s", want, udpTable)
		}
	}
	if strings.Contains(udpTable, "17.50") || strings.Contains(udpTable, "0.18") {
		t.Errorf("udp table averaged the two legs:\n%s", udpTable)
	}

	failed := up
	failed.Download = nil
	failed.DownloadError = "download: no data within 25s"
	failedTable := m.formatThroughputTable(common.TCPTest, []common.TestResult{failed})
	if !strings.Contains(failedTable, throughputRow("Large Up", 941.2, 943, 945.7, "N/A")) {
		t.Errorf("failed-download table lost the upload row:\n%s", failedTable)
	}
	if !strings.Contains(failedTable, "Large Down   failed          failed          failed          N/A") {
		t.Errorf("failed-download table missing the failed row:\n%s", failedTable)
	}

	upV6 := up
	upV6.Download = &common.TestResult{Type: common.TCPTest, Direction: common.DirectionDownload, Size: common.LargeTest, MinThroughput: 900, MeanThroughput: 920.1, MaxThroughput: 950}
	upV6.MinThroughput, upV6.MeanThroughput, upV6.MaxThroughput = 800, 843, 900
	merged := m.formatThroughputTable(common.TCPTest, []common.TestResult{up, upV6})
	for _, want := range []string{throughputRow("Large Up", 800, 893, 945.7, "N/A"), throughputRow("Large Down", 900, 930.1, 950, "N/A")} {
		if !strings.Contains(merged, want) {
			t.Errorf("merged table missing row %q:\n%s", want, merged)
		}
	}
}

// formatResult names each leg on its own and never folds them together.
func TestFormatResultUpDown(t *testing.T) {
	m := bareModel()
	cases := []struct {
		name   string
		result common.TestResult
		want   string
	}{
		{
			name:   "tcp one-way unchanged",
			result: common.TestResult{Type: common.TCPTest, Duration: 9.8, MeanThroughput: 943},
			want:   "TCP Test - Duration: 9.80s, Throughput: 943.00 Mbps\n",
		},
		{
			name: "tcp up and down",
			result: common.TestResult{Type: common.TCPTest, Duration: 9.8, MeanThroughput: 943,
				Download: &common.TestResult{Type: common.TCPTest, Direction: common.DirectionDownload, MeanThroughput: 940.1}},
			want: "TCP Test - Duration: 9.80s, Up: 943.00 Mbps, Down: 940.10 Mbps\n",
		},
		{
			name:   "tcp download failed",
			result: common.TestResult{Type: common.TCPTest, Duration: 9.8, MeanThroughput: 943, DownloadError: "download: no data within 25s"},
			want:   "TCP Test - Duration: 9.80s, Up: 943.00 Mbps, Down: failed\n",
		},
		{
			name:   "udp one-way shows the three buckets",
			result: common.TestResult{Type: common.UDPTest, Duration: 10, MeanThroughput: 99.9, PacketLoss: 0.1, PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 2},
			want:   "UDP Test - Duration: 10.00s, Throughput: 99.90 Mbps, Loss: 0.10% (lost 3, ooo 1, corrupt 2)\n",
		},
		{
			name:   "udp zero buckets still read zero",
			result: common.TestResult{Type: common.UDPTest, Duration: 10, MeanThroughput: 99.9},
			want:   "UDP Test - Duration: 10.00s, Throughput: 99.90 Mbps, Loss: 0.00% (lost 0, ooo 0, corrupt 0)\n",
		},
		{
			name: "udp up and down keeps loss and buckets per leg",
			result: common.TestResult{Type: common.UDPTest, Duration: 10, MeanThroughput: 99.9, PacketLoss: 0.1,
				PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 2,
				Download: &common.TestResult{Type: common.UDPTest, Direction: common.DirectionDownload, MeanThroughput: 99.75, PacketLoss: 0.25, PacketsLost: 1}},
			want: "UDP Test - Duration: 10.00s, Up: 99.90 Mbps, Down: 99.75 Mbps, Loss up/down: 0.10%/0.25% (lost 3/1, ooo 1/0, corrupt 2/0)\n",
		},
		{
			name:   "udp download failed keeps the upload loss and buckets",
			result: common.TestResult{Type: common.UDPTest, Duration: 10, MeanThroughput: 99.9, PacketLoss: 0.1, PacketsLost: 2, PayloadCorrupted: 1, DownloadError: "download refused by server (busy)"},
			want:   "UDP Test - Duration: 10.00s, Up: 99.90 Mbps, Down: failed, Loss: 0.10% (lost 2, ooo 0, corrupt 1)\n",
		},
		{
			name: "quic up and down",
			result: common.TestResult{Type: common.QUICTest, Duration: 9.99, MeanThroughput: 880.9,
				Download: &common.TestResult{Type: common.QUICTest, Direction: common.DirectionDownload, MeanThroughput: 872}},
			want: "QUIC Test - Duration: 9.99s, Up: 880.90 Mbps, Down: 872.00 Mbps\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.formatResult(tc.result); got != tc.want {
				t.Errorf("formatResult = %q, want %q", got, tc.want)
			}
			if strings.Contains(m.formatResult(tc.result), "941.55") {
				t.Error("formatResult combined the two legs")
			}
		})
	}
}

// The "Current Test" heading names the leg a report belongs to, so the bar
// dropping back to zero for the download leg is not read as a stalled or
// restarted test; a report without a direction keeps the plain heading.
func TestProgressTestNameCarriesLeg(t *testing.T) {
	const label = "TCP large (IPv4)"
	for _, tc := range []struct {
		dir  common.Direction
		want string
	}{
		{"", label},
		{common.DirectionUpload, "TCP large (IPv4) upload"},
		{common.DirectionDownload, "TCP large (IPv4) download"},
	} {
		if got := progressTestName(label, tc.dir); got != tc.want {
			t.Errorf("progressTestName(%q, %q) = %q, want %q", label, tc.dir, got, tc.want)
		}
	}
}

// The live stats line says what the client received during the download
// leg instead of presenting it as sent; upload reports are unchanged.
func TestFormatProgressStatsReceived(t *testing.T) {
	down := formatProgressStats(common.TestProgress{Direction: common.DirectionDownload, ElapsedTime: 2.5, CurrentRate: 940.1, BytesReceived: 1288490188, PacketsReceived: 4915})
	if want := "Elapsed: 2.5s | Rate: 940.10 Mbps | Received: 1.20 GB | Packets: 4915"; down != want {
		t.Errorf("download stats = %q, want %q", down, want)
	}
	up := formatProgressStats(common.TestProgress{ElapsedTime: 2.5, CurrentRate: 943, BytesSent: 1288490188, PacketsSent: 123})
	if want := "Elapsed: 2.5s | Rate: 943.00 Mbps | Sent: 1.20 GB | Packets: 123"; up != want {
		t.Errorf("upload stats = %q, want %q", up, want)
	}
	if strings.Contains(up, "Received") || strings.Contains(down, "Sent") {
		t.Error("direction words leaked across legs")
	}
}

// withAddress stamps the download leg too, so a dual-stack run keeps each
// family's download in its own table.
func TestWithAddressStampsDownload(t *testing.T) {
	r := common.TestResult{Type: common.TCPTest, Download: &common.TestResult{Type: common.TCPTest, Direction: common.DirectionDownload}}
	got := withAddress(r, "192.0.2.1")
	if got.Address != "192.0.2.1" || got.Download == nil || got.Download.Address != "192.0.2.1" {
		t.Fatalf("withAddress = %+v / download %+v", got, got.Download)
	}
	if plain := withAddress(common.TestResult{Type: common.TCPTest}, "192.0.2.1"); plain.Address != "192.0.2.1" || plain.Download != nil {
		t.Fatalf("withAddress on a one-way result = %+v", plain)
	}
}
