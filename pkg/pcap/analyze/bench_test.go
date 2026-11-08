package analyze_test

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzers"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

// BenchmarkAnalyze measures the cost per packet over a 200k-packet
// headers-only capture of 100 TCP connections and a UDP stream. "core" runs
// one analyzer that only counts: the core's own work (read, decode, flow
// table, locality), which allocates nothing per packet. "registered" runs
// every single-capture analyzer, as the post-run analysis does. Together
// they bound the cost of the --pcap-analyze cap (DefaultAutoMaxBytes:
// 256 MB of 144-byte records, about 1.8M packets).
func BenchmarkAnalyze(b *testing.B) {
	c := analyzetest.New(b)
	for i := 0; i < 100; i++ {
		conn := analyzetest.NewTCP(c, c, netip.AddrPortFrom(client4.Addr(), uint16(40000+i)), server4,
			analyzetest.ServerTTL(52), analyzetest.Step(20*time.Microsecond))
		conn.Handshake()
		for j := 0; j < 950; j++ {
			conn.Data(true, 1448)
			conn.ACK(false)
		}
		conn.FIN(true)
	}
	udpClient := netip.AddrPortFrom(client4.Addr(), 39000)
	for c.Packets() < 200_000 {
		c.UDP(udpClient, server4, analyzetest.UDPStamp(uint32(c.Packets()), c.Now(), 1200), 1200)
		c.Advance(50 * time.Microsecond)
	}
	path := c.Path()
	st, err := os.Stat(path)
	if err != nil {
		b.Fatal(err)
	}
	var seen int64
	count := analyze.Factory{Name: "count", New: func() analyze.Analyzer {
		return analyzerFunc(func(*analyze.Packet) { seen++ })
	}}
	for _, bc := range []struct {
		name      string
		analyzers []analyze.Factory
	}{
		{"core", []analyze.Factory{count}},
		{"registered", analyzers.Single()},
	} {
		b.Run(bc.name, func(b *testing.B) {
			opts := analyze.Options{LocalAddrs: []netip.Addr{client4.Addr()}, Analyzers: bc.analyzers}
			b.SetBytes(st.Size())
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rep, err := analyze.Analyze(context.Background(), analyze.FileInput("bench", path), opts)
				if err != nil {
					b.Fatal(err)
				}
				if rep.Decoded != int64(c.Packets()) {
					b.Fatalf("decoded %d of %d", rep.Decoded, c.Packets())
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(c.Packets())*float64(b.N)/b.Elapsed().Seconds(), "packets/s")
		})
	}
}
