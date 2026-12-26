package analyzers_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzers"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

// Wireshark writes the packets of several interfaces when each one's buffer
// is handed over. Of a connection that leaves by one and comes back by
// another, the data or the acknowledgements are then late in the file. A
// clean connection must not read as one that retransmits or that waits for
// the receive window.
func TestInterfacesWrittenOutOfOrder(t *testing.T) {
	type record struct {
		at    time.Time
		iface int
		data  []byte
		wire  int
	}
	clock := analyzetest.New(t)
	var records []record
	conn := analyzetest.NewTCP(analyzetest.SinkFunc(func(s analyzetest.Segment) {
		data, wire := clock.Frame(s)
		iface := 0
		if s.Src == server {
			iface = 1
		}
		records = append(records, record{clock.Now(), iface, data, wire})
	}), clock, clientPort(51000), server)
	conn.Handshake()
	for range 1000 {
		conn.Data(true, seg)
		conn.Data(true, seg)
		conn.ACK(false)
		clock.Advance(time.Millisecond)
	}

	analyzed := func(name string, records []record) *common.PCAPAnalysis {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		nic := pcapgo.NgInterface{Name: "eth0", LinkType: layers.LinkTypeEthernet, SnapLength: 128, TimestampResolution: 9}
		w, err := pcapgo.NewNgWriterInterface(f, nic, pcapgo.DefaultNgWriterOptions)
		if err != nil {
			t.Fatal(err)
		}
		nic.Name = "eth1"
		if _, err := w.AddInterface(nic); err != nil {
			t.Fatal(err)
		}
		for _, r := range records {
			ci := gopacket.CaptureInfo{Timestamp: r.at, CaptureLength: len(r.data), Length: r.wire, InterfaceIndex: r.iface}
			if err := w.WritePacket(ci, r.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		rep, err := analyze.Analyze(context.Background(), analyze.FileInput("capture", path), analyze.Options{Analyzers: analyzers.Single()})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Decoded != int64(len(records)) {
			t.Errorf("%s: %d of %d packets decoded", name, rep.Decoded, len(records))
		}
		return rep
	}

	inOrder := analyzed("in-order.pcapng", records)
	for lateIface, direction := range []string{"data", "acknowledgements"} {
		written := func(r record) time.Time {
			if r.iface != lateIface {
				return r.at
			}
			return r.at.Truncate(250 * time.Millisecond).Add(250 * time.Millisecond)
		}
		mixed := slices.SortedStableFunc(slices.Values(records), func(a, b record) int { return written(a).Compare(written(b)) })
		late := analyzed(direction+"-late.pcapng", mixed)
		if !reflect.DeepEqual(late.Findings, inOrder.Findings) {
			t.Errorf("findings with the %s written late:\n%+v\nwant those of the file in order:\n%+v", direction, late.Findings, inOrder.Findings)
		}
	}
}
