package client

import (
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
)

type fullPacketsConfig bool

func (f fullPacketsConfig) RequestPCAPFullPackets() bool { return bool(f) }

// Every client capture (automatic, --pcap FILE, bufferbloat) records headers
// only unless --pcap-full-packets asks for whole packets.
func TestPCAPSnapLenPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config interface{}
		want   int
	}{
		{"no config", nil, pcap.HeaderSnapLen},
		{"flag off", fullPacketsConfig(false), pcap.HeaderSnapLen},
		{"flag on", fullPacketsConfig(true), pcap.FullSnapLen},
	} {
		c := &Client{config: tc.config}
		if got := c.pcapSnapLen(); got != tc.want {
			t.Errorf("%s: capture snaplen = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// Without a capture (or with a failed test) a result is left alone; the
// server's verdict on a download leg is kept.
func TestNoteCapturePressureWithoutCapture(t *testing.T) {
	c := &Client{}
	r := &common.TestResult{Type: common.TCPTest, Download: &common.TestResult{
		CapturePressure: []common.CapturePressure{{Side: common.CaptureSideServer, Dropped: 3, Note: "n"}},
	}}
	c.noteCapturePressure(r, nil)
	c.noteCapturePressure(nil, nil)
	if r.CapturePressure != nil || len(r.Download.CapturePressure) != 1 {
		t.Fatalf("result changed without a client capture: %+v / %+v", r.CapturePressure, r.Download.CapturePressure)
	}
}

// The server's verdict on each stream's download reaches the leg the
// client reports, one entry for the server however many streams ran.
func TestServerCapturePressureReachesDownloadLeg(t *testing.T) {
	now := time.Now()
	out := tcpDownloadOutcome{bytesReceived: 1 << 20, recvStart: now, recvEnd: now.Add(time.Second)}
	req := &common.TestRequest{TestType: common.TCPTest, Size: common.LargeTest, Parallel: 2}
	var streams []common.TestResult
	for _, dropped := range []uint64{40, 70} {
		srv := &common.TestResult{CapturePressure: []common.CapturePressure{{Side: common.CaptureSideServer, Dropped: dropped, Note: "n"}}}
		streams = append(streams, applyClientReceiveWindow(srv, out, now, req))
	}
	if streams[0].CapturePressure[0].Dropped != 40 {
		t.Fatalf("stream download lost the server's verdict: %+v", streams[0].CapturePressure)
	}
	total := aggregateTCPStreams(streams, nil, common.DirectionDownload, common.TCPTest, common.LargeTest, 2, 0)
	if len(total.CapturePressure) != 1 || total.CapturePressure[0].Dropped != 70 || total.CapturePressure[0].Side != common.CaptureSideServer {
		t.Fatalf("aggregate capture pressure = %+v", total.CapturePressure)
	}

	old := applyClientReceiveWindow(&common.TestResult{}, out, now, req)
	if old.CapturePressure != nil {
		t.Fatalf("a server that sent nothing produced %+v", old.CapturePressure)
	}
}
