package server

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap"
)

func TestCaptureInterest(t *testing.T) {
	cases := []struct {
		name  string
		trial bool
		info  *common.ServerConnInfo
		class pcap.PinClass
		why   string
	}{
		{"trial without a view", true, nil, pcap.PinInvestigation, "investigation trial"},
		{"no view", false, nil, pcap.PinNone, ""},
		{"clean", false, &common.ServerConnInfo{TCP: &common.TCPKernelStats{BytesSent: 1 << 20, DataSegsIn: 1000}}, pcap.PinNone, ""},
		{"ordinary congestion loss", false, &common.ServerConnInfo{TCP: &common.TCPKernelStats{BytesSent: 1 << 20, BytesRetrans: 1000, DataSegsIn: 1000, RcvOOOPack: 3}}, pcap.PinNone, ""},
		{"RTO", false, &common.ServerConnInfo{TCP: &common.TCPKernelStats{TotalRTO: 2}}, pcap.PinLoss, "2 RTOs"},
		{"retransmissions", false, &common.ServerConnInfo{TCP: &common.TCPKernelStats{BytesSent: 1000, BytesRetrans: 50}}, pcap.PinLoss, "5.0% retransmitted"},
		{"missing segments", false, &common.ServerConnInfo{TCP: &common.TCPKernelStats{DataSegsIn: 1000, RcvOOOPack: 40}}, pcap.PinLoss, "40 out-of-order segments received"},
		{"host drops on a quiet host", false, &common.ServerConnInfo{Host: &common.HostCounterDelta{IPInReceives: 10, IPInDelivers: 7}}, pcap.PinLoss, "3 packets dropped on the server host"},
		{"host drops on a busy host", false, &common.ServerConnInfo{Host: &common.HostCounterDelta{IPInReceives: 10, IPInDelivers: 7, ConcurrentConns: 2}}, pcap.PinNone, ""},
	}
	for _, tc := range cases {
		class, why := captureInterest(tc.trial, tc.info)
		if class != tc.class || why != tc.why {
			t.Errorf("%s: got %v %q, want %v %q", tc.name, class, why, tc.class, tc.why)
		}
	}
}

// An investigation trial pins the server capture's segments covering it,
// and the index names the trial and its client.
func TestTrialConnectionPinsCaptureSegment(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = s.Stop() }()

	dir := t.TempDir()
	capture, err := pcap.NewLiveCapture(pcap.CaptureConfig{
		RingBufferSize: 16,
		Rotation:       &pcap.RotationConfig{Dir: dir, Prefix: "netsplain_server_", SegmentBytes: 4096, BudgetBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := capture.Start(); err != nil {
		t.Fatal(err)
	}
	s.pinCapture.Store(capture)
	defer s.pinCapture.Store(nil)
	if err := capture.CapturePacket(make([]byte, 100), time.Now()); err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := conn.Write([]byte(`{"trial":true,"type":"tcp","size":"small","parallel":1,"duration":5,"buffer-size":0}` + "\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	ack := make([]byte, 64)
	if _, err := conn.Read(ack); err != nil {
		t.Fatalf("ready ack: %v", err)
	}
	_ = conn.(*net.TCPConn).SetLinger(0)
	_ = conn.Close()

	deadline := time.Now().Add(8 * time.Second)
	for capture.RingSummary().Pinned == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the trial did not pin the capture segment")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := capture.Stop(); err != nil {
		t.Fatal(err)
	}
	idx, err := pcap.ReadRingIndex(capture.RingSummary().IndexPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Segments) != 1 || idx.Segments[0].Pinned != "investigation" ||
		!strings.HasPrefix(idx.Segments[0].PinReason, "investigation trial from 127.0.0.1:") {
		t.Fatalf("index segments %+v", idx.Segments)
	}
}

// Without a capture the server reports no capture pressure.
func TestCapturePressureWithoutCapture(t *testing.T) {
	s := &Server{}
	if got := s.capturePressure(time.Now().Add(-5*time.Second), time.Now()); got != nil {
		t.Fatalf("capturePressure without a capture = %+v", got)
	}
}
