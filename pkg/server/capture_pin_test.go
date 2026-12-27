package server

import (
	"net"
	"slices"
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
		{"host drops on a quiet host", false, &common.ServerConnInfo{ClientAddr: "192.0.2.1:40000", Host: &common.HostCounterDelta{IPInReceives: 10, IPInDelivers: 7}}, pcap.PinLoss, "3 packets dropped on the server host"},
		{"host drops on a busy host", false, &common.ServerConnInfo{ClientAddr: "192.0.2.1:40000", Host: &common.HostCounterDelta{IPInReceives: 10, IPInDelivers: 7, ConcurrentConns: 2}}, pcap.PinNone, ""},
		{"host drops, IPv4 on a dual-stack listener", false, &common.ServerConnInfo{ClientAddr: "[::ffff:192.0.2.1]:40000", Host: &common.HostCounterDelta{IPInReceives: 10, IPInDelivers: 7}}, pcap.PinLoss, "3 packets dropped on the server host"},
		// The counters are IPv4's: other traffic's when the connection is not.
		{"host drops during an IPv6 test", false, &common.ServerConnInfo{ClientAddr: "[2001:db8::1]:40000", Host: &common.HostCounterDelta{IPInReceives: 10, IPInDelivers: 7}}, pcap.PinNone, ""},
		{"loss during an IPv6 test", false, &common.ServerConnInfo{ClientAddr: "[2001:db8::1]:40000", TCP: &common.TCPKernelStats{TotalRTO: 2}, Host: &common.HostCounterDelta{IPInReceives: 10, IPInDelivers: 7}}, pcap.PinLoss, "2 RTOs"},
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

// A connection that calls itself a trial and stays open pins what a trial
// takes, and leaves the rest of the capture to others. One with loss pins all
// of its time.
func TestLongTrialPinsOnlyItsStart(t *testing.T) {
	for _, tt := range []struct {
		trial bool
		want  string
	}{{true, "investigation   "}, {false, "loss loss loss loss"}} {
		capture, err := pcap.NewLiveCapture(pcap.CaptureConfig{
			Rotation: &pcap.RotationConfig{Dir: t.TempDir(), Prefix: "netsplain_server_", RotateInterval: time.Second},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := capture.Start(); err != nil {
			t.Fatal(err)
		}
		start := time.Now().Add(-time.Hour)
		for i := range 4 {
			if err := capture.CapturePacket(make([]byte, 100), start.Add(time.Duration(i)*20*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
		s := &Server{}
		s.pinCapture.Store(capture)
		d := &connDiag{start: start, clientAddr: "192.0.2.1:40000"}
		d.last.Store(&common.ServerConnInfo{TCP: &common.TCPKernelStats{TotalRTO: 2}})
		s.pinConnCapture(d, tt.trial)
		if err := capture.Stop(); err != nil {
			t.Fatal(err)
		}
		idx, err := pcap.ReadRingIndex(capture.RingSummary().IndexPath)
		if err != nil {
			t.Fatal(err)
		}
		var pins []string
		for _, seg := range idx.Segments {
			pins = append(pins, seg.Pinned)
		}
		if got := strings.Join(pins, " "); got != tt.want {
			t.Errorf("trial %v: an hour's segments are pinned %q, want %q", tt.trial, got, tt.want)
		}
	}
}

// A client that calls every connection a trial loses its own oldest pins, not
// those of others, whatever address of its network it comes from.
func TestClientsShareThePins(t *testing.T) {
	const packetSize = 1000
	const segmentSize = 24 + 16 + packetSize // with the headers of the file and the packet
	capture, err := pcap.NewLiveCapture(pcap.CaptureConfig{
		Rotation: &pcap.RotationConfig{Dir: t.TempDir(), Prefix: "netsplain_server_", SegmentBytes: segmentSize, BudgetBytes: 1 << 20, PinnedBudgetBytes: 3 * segmentSize},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := capture.Start(); err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	s.pinCapture.Store(capture)
	start := time.Now().Add(-time.Hour)
	for i, client := range []string{"192.0.2.1:40000", "[2001:db8::1]:40000", "[2001:db8::2]:40000", "[2001:db8::3]:40000", "[2001:db8::4]:40000"} {
		at := start.Add(time.Duration(i) * time.Minute)
		if err := capture.CapturePacket(make([]byte, packetSize), at); err != nil {
			t.Fatal(err)
		}
		s.pinConnCapture(&connDiag{start: at, clientAddr: client}, true)
	}
	if err := capture.Stop(); err != nil {
		t.Fatal(err)
	}
	idx, err := pcap.ReadRingIndex(capture.RingSummary().IndexPath)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, seg := range idx.Segments {
		if client, ok := strings.CutPrefix(seg.PinReason, "investigation trial from "); ok {
			got = append(got, client)
		}
	}
	if want := []string{"192.0.2.1:40000", "[2001:db8::3]:40000", "[2001:db8::4]:40000"}; !slices.Equal(got, want) {
		t.Errorf("the pins left are those of %v, want %v", got, want)
	}
}

func TestClientNetwork(t *testing.T) {
	for client, want := range map[string]string{
		"192.0.2.7:40000":              "192.0.2.7",
		"[::ffff:192.0.2.7]:40000":     "192.0.2.7",
		"[2001:db8:1:2:3:4:5:6]:40000": "2001:db8:1:2::/64",
		"[fe80::1%eth0]:40000":         "fe80::/64",
		"unknown":                      "unknown",
	} {
		if got := clientNetwork(client); got != want {
			t.Errorf("%s: %s, want %s", client, got, want)
		}
	}
}

// Without a capture the server reports no capture pressure.
func TestCapturePressureWithoutCapture(t *testing.T) {
	s := &Server{}
	if got := s.capturePressure(time.Now().Add(-5*time.Second), time.Now()); got != nil {
		t.Fatalf("capturePressure without a capture = %+v", got)
	}
}
