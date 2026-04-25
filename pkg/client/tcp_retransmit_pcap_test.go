//go:build linux && cgo

package client

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	retransmitTestLocal  = "192.0.2.10:40001"
	retransmitTestRemote = "192.0.2.20:5201"
	retransmitTestMSS    = 1460
)

// retransmitTestSegment builds an IPv4/TCP packet from the local to the
// remote end of the measured connection carrying payloadLen bytes at seq.
func retransmitTestSegment(t *testing.T, seq uint32, payloadLen int) gopacket.Packet {
	t.Helper()
	return retransmitTestPacket(t, "192.0.2.10", "192.0.2.20", 40001, 5201, seq, payloadLen, false)
}

// retransmitTestPacket serialises an IPv4/TCP packet; ack marks a pure ACK.
func retransmitTestPacket(t *testing.T, srcIP, dstIP string, srcPort, dstPort int, seq uint32, payloadLen int, ack bool) gopacket.Packet {
	t.Helper()

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	ip4 := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    net.ParseIP(srcIP),
		DstIP:    net.ParseIP(dstIP),
		Protocol: layers.IPProtocolTCP,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
		ACK:     ack,
		Window:  65535,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	if err := gopacket.SerializeLayers(buf, opts, ip4, tcp, gopacket.Payload(make([]byte, payloadLen))); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: false, NoCopy: true})
}

func newRetransmitTestDetector() *packetCaptureDetector {
	return &packetCaptureDetector{seqTracker: make(map[string]uint32)}
}

// An in-order segment starts exactly at the expected sequence and must not
// count as a retransmission.
func TestPacketCaptureDetectorInOrderSegmentsAreNotRetransmissions(t *testing.T) {
	d := newRetransmitTestDetector()

	const segments = 50
	seq := uint32(1000)
	for i := 0; i < segments; i++ {
		d.analyzePacket(retransmitTestSegment(t, seq, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
		seq += retransmitTestMSS
	}

	if d.retransmitCount != 0 {
		t.Errorf("retransmitCount = %d for %d in-order segments, want 0", d.retransmitCount, segments)
	}
	if d.fastRetransmit != 0 || d.timeoutRetransmit != 0 {
		t.Errorf("fast = %d, timeout = %d, want 0 and 0", d.fastRetransmit, d.timeoutRetransmit)
	}
	if d.dataSegments != segments {
		t.Errorf("dataSegments = %d, want %d", d.dataSegments, segments)
	}
}

func TestPacketCaptureDetectorCountsDuplicateSegment(t *testing.T) {
	d := newRetransmitTestDetector()

	segs := []uint32{1000, 1000 + retransmitTestMSS, 1000 + 2*retransmitTestMSS}
	for _, seq := range segs {
		d.analyzePacket(retransmitTestSegment(t, seq, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
	}

	d.analyzePacket(retransmitTestSegment(t, segs[1], retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
	if d.retransmitCount != 1 {
		t.Fatalf("retransmitCount = %d after one duplicate, want 1", d.retransmitCount)
	}

	d.analyzePacket(retransmitTestSegment(t, 1000+3*retransmitTestMSS, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
	if d.retransmitCount != 1 {
		t.Errorf("retransmitCount = %d after resuming in order, want 1", d.retransmitCount)
	}
}

// A run of retransmissions after a timeout repeats several old segments;
// tracking the highest byte seen (instead of the last segment's end) keeps
// each of them visible.
func TestPacketCaptureDetectorOldRetransmissionsDoNotRegressTracker(t *testing.T) {
	d := newRetransmitTestDetector()

	for _, seq := range []uint32{1000, 2000, 3000} {
		d.analyzePacket(retransmitTestSegment(t, seq, 1000), retransmitTestLocal, retransmitTestRemote)
	}
	for _, seq := range []uint32{1000, 2000} {
		d.analyzePacket(retransmitTestSegment(t, seq, 1000), retransmitTestLocal, retransmitTestRemote)
	}
	if d.retransmitCount != 2 {
		t.Errorf("retransmitCount = %d for two old retransmissions, want 2", d.retransmitCount)
	}

	d.analyzePacket(retransmitTestSegment(t, 4000, 1000), retransmitTestLocal, retransmitTestRemote)
	if d.retransmitCount != 2 {
		t.Errorf("retransmitCount = %d after new data, want 2", d.retransmitCount)
	}
}

// Sequence numbers wrap at 2^32: a segment whose sequence is numerically
// far below the previous one is the continuation, not a retransmission.
func TestPacketCaptureDetectorSequenceWraparoundIsNotRetransmission(t *testing.T) {
	d := newRetransmitTestDetector()

	seq := uint32(0xFFFFFFFF - 3*retransmitTestMSS)
	for i := 0; i < 10; i++ {
		d.analyzePacket(retransmitTestSegment(t, seq, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
		seq += retransmitTestMSS
	}
	if seq >= 0xFFFFFFFF-3*retransmitTestMSS {
		t.Fatal("test did not cross the sequence wrap")
	}
	if d.retransmitCount != 0 {
		t.Errorf("retransmitCount = %d across the sequence wrap, want 0", d.retransmitCount)
	}

	d.analyzePacket(retransmitTestSegment(t, seq-retransmitTestMSS, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
	if d.retransmitCount != 1 {
		t.Errorf("retransmitCount = %d for a duplicate after the wrap, want 1", d.retransmitCount)
	}
}

func TestPacketCaptureDetectorSeqBefore(t *testing.T) {
	cases := []struct {
		a, b uint32
		want bool
	}{
		{1000, 1100, true},
		{1100, 1100, false},
		{1100, 1000, false},
		{0xFFFFFF00, 0x00000010, true},
		{0x00000010, 0xFFFFFF00, false},
		{0x7FFFFFFF, 0, false},
		{0x80000001, 0, true},
		{0, 0x80000000, true},
	}
	for _, tc := range cases {
		if got := seqBefore(tc.a, tc.b); got != tc.want {
			t.Errorf("seqBefore(%#x, %#x) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// Pure ACKs carry a sequence at or behind the next expected byte; they are
// not data and must never count as retransmissions.
func TestPacketCaptureDetectorIgnoresSegmentsWithoutPayload(t *testing.T) {
	d := newRetransmitTestDetector()

	d.analyzePacket(retransmitTestSegment(t, 1000, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
	for i := 0; i < 5; i++ {
		d.analyzePacket(retransmitTestPacket(t, "192.0.2.10", "192.0.2.20", 40001, 5201, 1000, 0, true), retransmitTestLocal, retransmitTestRemote)
	}
	if d.retransmitCount != 0 {
		t.Errorf("retransmitCount = %d after pure ACKs, want 0", d.retransmitCount)
	}
	if d.dataSegments != 1 {
		t.Errorf("dataSegments = %d, want 1 (ACKs are not data)", d.dataSegments)
	}
}

// A capture window with no packets must report unknown (nil) so the caller
// falls through to "unavailable".
func TestPacketCaptureDetectorStatsNilWithoutObservedData(t *testing.T) {
	d := newRetransmitTestDetector()
	if got := d.stats(); got != nil {
		t.Fatalf("stats() with no packets = %+v, want nil", got)
	}

	d.analyzePacket(retransmitTestPacket(t, "192.0.2.20", "192.0.2.10", 5201, 40001, 7000, 0, true), retransmitTestLocal, retransmitTestRemote)
	if got := d.stats(); got != nil {
		t.Fatalf("stats() after only ACKs = %+v, want nil", got)
	}

	d.analyzePacket(retransmitTestPacket(t, "192.0.2.30", "192.0.2.40", 55555, 443, 1000, 100, false), retransmitTestLocal, retransmitTestRemote)
	if got := d.stats(); got != nil {
		t.Fatalf("stats() after an unrelated flow = %+v, want nil", got)
	}

	d.analyzePacket(retransmitTestSegment(t, 1000, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
	d.analyzePacket(retransmitTestSegment(t, 1000, retransmitTestMSS), retransmitTestLocal, retransmitTestRemote)
	got := d.stats()
	if got == nil {
		t.Fatal("stats() after observed data = nil, want a measurement")
	}
	if got.Method != "packet_capture" || got.TotalRetransmissions != 1 {
		t.Errorf("stats() = %+v, want Method packet_capture and 1 retransmission", got)
	}
}
