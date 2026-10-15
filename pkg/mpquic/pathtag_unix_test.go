//go:build linux || darwin || freebsd

package mpquic

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// The listener's batch reader drops tags from the batch, moving the
// datagrams after them forward (contents, not slots: the fork recycles
// each slot's buffer by index), and never returns an empty batch.
func TestReadBatchTakesTags(t *testing.T) {
	s, err := listenSocket("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sender, err := net.DialUDP("udp4", nil, s.UDPConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	token := newPathToken()
	tag := marshalPathTag(token, ap("10.0.0.1:40000"))
	send := func(b []byte) {
		if _, err := sender.Write(b); err != nil {
			t.Fatal(err)
		}
	}

	ms := make([]ipv4.Message, 8)
	slots := make([][]byte, len(ms))
	for i := range ms {
		slots[i] = make([]byte, 1500)
		ms[i].Buffers = [][]byte{slots[i]}
		ms[i].OOB = make([]byte, 128)
	}
	read := func(want ...string) {
		t.Helper()
		_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
		var got []string
		for len(got) < len(want) {
			n, err := s.ReadBatch(ms, 0)
			if err != nil {
				t.Fatalf("read batch: %v (got %q)", err, got)
			}
			if n == 0 {
				t.Fatal("ReadBatch returned no message and no error")
			}
			for i := 0; i < n; i++ {
				if &ms[i].Buffers[0][0] != &slots[i][0] {
					t.Fatalf("slot %d's buffer was swapped", i)
				}
				if ua, ok := ms[i].Addr.(*net.UDPAddr); !ok || ua.AddrPort().Port() != uint16(sender.LocalAddr().(*net.UDPAddr).Port) {
					t.Errorf("message %d from %v", i, ms[i].Addr)
				}
				got = append(got, string(ms[i].Buffers[0][:ms[i].N]))
			}
		}
		for i := range want {
			if i >= len(got) || got[i] != want[i] {
				t.Fatalf("read %q, want %q", got, want)
			}
		}
	}

	send([]byte("\x41one"))
	send(tag)
	send([]byte("\x41two"))
	send(tag)
	send(tag)
	send([]byte("\x41three"))
	time.Sleep(50 * time.Millisecond)
	read("\x41one", "\x41two", "\x41three")

	send(tag)
	send(tag)
	time.Sleep(50 * time.Millisecond)
	go func() {
		time.Sleep(50 * time.Millisecond)
		send([]byte("\x41four"))
	}()
	read("\x41four")

	remote := unmapAP(sender.LocalAddr().(*net.UDPAddr).AddrPort())
	if got := s.tagged(token); got[remote] != ap("10.0.0.1:40000") || len(got) != 1 {
		t.Errorf("tags recorded %v", got)
	}

	f := s.snapshot(nil)[flowKey{local: netip.MustParseAddr("127.0.0.1"), remote: remote}]
	if f.rxPackets != 9 {
		t.Errorf("tuple counted %d datagrams, want 9 (4 data + 5 tags)", f.rxPackets)
	}
}
