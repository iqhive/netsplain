package analyze

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

// With the table full, a new connection on the 4-tuple of an earlier one
// goes untracked like any other new flow. Its sequence numbers would read
// as holes and retransmissions in the earlier one.
func TestFullTableLeavesReusedTupleUntracked(t *testing.T) {
	client, server := netip.MustParseAddrPort("192.0.2.5:51234"), netip.MustParseAddrPort("203.0.113.50:5201")
	now := time.Unix(1_000_000, 0)
	tcp := func(from, to netip.AddrPort, h layers.TCP, payload int) *Packet {
		now = now.Add(time.Millisecond)
		return &Packet{Timestamp: now, Src: from.Addr(), Dst: to.Addr(), SrcPort: from.Port(), DstPort: to.Port(), TCP: &h, PayloadLen: payload}
	}
	table := newFlowTable(nil)
	first := table.assign(tcp(client, server, layers.TCP{SYN: true, Seq: 1000}, 0))
	table.assign(tcp(server, client, layers.TCP{SYN: true, ACK: true, Seq: 5000, Ack: 1001}, 0))
	table.assign(tcp(client, server, layers.TCP{FIN: true, ACK: true, Seq: 1001, Ack: 5001}, 0))
	if first == nil || first.Packets != [2]int64{2, 1} {
		t.Fatalf("the first connection: %+v", first)
	}

	other := func(i int) *Packet {
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), uint16(1024+i>>16))
		return tcp(src, server, layers.TCP{SYN: true, Seq: 1}, 0)
	}
	for i := 0; len(table.all) < maxFlows; i++ {
		if table.assign(other(i)) == nil {
			t.Fatalf("no room with %d flows of %d", len(table.all), maxFlows)
		}
	}
	if table.assign(other(maxFlows)) != nil || table.untracked != 1 {
		t.Fatalf("a flow over the bound: %d untracked, want 1", table.untracked)
	}

	for i, p := range []*Packet{
		tcp(client, server, layers.TCP{SYN: true, Seq: 900_000}, 0),
		tcp(server, client, layers.TCP{SYN: true, ACK: true, Seq: 7000, Ack: 900_001}, 0),
		tcp(client, server, layers.TCP{ACK: true, Seq: 900_001, Ack: 7001}, 1448),
	} {
		if f := table.assign(p); f != nil {
			t.Errorf("packet %d of the second connection went to %s", i+1, f.ID)
		}
		if want := int64(2 + i); table.untracked != want {
			t.Errorf("after packet %d of the second connection %d packets are untracked, want %d", i+1, table.untracked, want)
		}
	}
	if first.Packets != [2]int64{2, 1} || first.SYNs != 1 || first.Bytes != [2]int64{} {
		t.Errorf("the second connection changed the first one: %+v", first)
	}

	// The flows in the table still get their packets.
	if f := table.assign(tcp(server, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 0, 7}), 1024), layers.TCP{SYN: true, ACK: true, Seq: 1, Ack: 2}, 0)); f == nil || !f.Answered {
		t.Errorf("a packet of a tracked flow went to %+v", f)
	}
}
