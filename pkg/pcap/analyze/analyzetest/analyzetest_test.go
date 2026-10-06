package analyzetest_test

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/google/gopacket/pcapgo"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

var (
	client4 = netip.MustParseAddrPort("192.0.2.5:51234")
	server4 = netip.MustParseAddrPort("203.0.113.50:5201")
	client6 = netip.MustParseAddrPort("[2001:db8::5]:51234")
	server6 = netip.MustParseAddrPort("[2001:db8::50]:5201")
)

// A 64 KB TSO super-segment costs a headers-only record: 128 bytes kept,
// the wire length in the record, and the core reads the full payload
// length back from it, over IPv4, IPv6 and VLAN-tagged Ethernet.
func TestTSOSegmentIsWrittenHeadersOnly(t *testing.T) {
	for _, tc := range []struct {
		name           string
		opts           []analyzetest.Option
		client, server netip.AddrPort
		payload        int
		vlans          int
	}{
		{"ipv4", nil, client4, server4, 65483, 0},
		{"vlan", []analyzetest.Option{analyzetest.WithVLAN(100)}, client4, server4, 65483, 1},
		{"ipv6", nil, client6, server6, 65503, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := analyzetest.New(t, tc.opts...)
			conn := analyzetest.NewTCP(c, c, tc.client, tc.server)
			conn.Handshake()
			conn.Data(true, tc.payload)

			r, err := pcapgo.NewReader(bytes.NewReader(c.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if r.Snaplen() != pcap.HeaderSnapLen {
				t.Fatalf("snaplen %d", r.Snaplen())
			}
			var last []byte
			var length int
			for {
				data, ci, err := r.ReadPacketData()
				if err != nil {
					break
				}
				last, length = data, ci.Length
			}
			if len(last) != pcap.HeaderSnapLen {
				t.Fatalf("data record holds %d bytes, want %d", len(last), pcap.HeaderSnapLen)
			}
			ipHdr := 20
			if tc.client.Addr().Is6() {
				ipHdr = 40
			}
			if want := 14 + 4*tc.vlans + ipHdr + 32 + tc.payload; length != want {
				t.Fatalf("record length %d, want the wire length %d", length, want)
			}

			f, rec := analyzetest.Recorder()
			rep := analyzetest.Run(t, c, analyze.Options{}, f)
			if rep.Packets != 4 || rep.Decoded != 4 || !rep.HeadersOnly {
				t.Fatalf("report: %d packets, %d decoded, headers only %v", rep.Packets, rep.Decoded, rep.HeadersOnly)
			}
			data := rec.Packets[3]
			if data.PayloadLen != tc.payload || !data.Truncated || data.VLANs != tc.vlans {
				t.Fatalf("decoded payload %d (truncated %v, %d VLANs), want %d", data.PayloadLen, data.Truncated, data.VLANs, tc.payload)
			}
			if data.Seq != 1001 || !data.FromClient || data.Flow != "tcp "+tc.client.String()+">"+tc.server.String() {
				t.Fatalf("data packet: %+v", data)
			}
		})
	}
}

// The pcapng variant reads back the same packets, payload prefix and wire
// lengths included.
func TestPcapNGRoundTrip(t *testing.T) {
	stamp := analyzetest.UDPStamp(7, analyzetest.DefaultStart, 1200)
	var got [2][]analyzetest.Seen
	for i, opts := range [][]analyzetest.Option{nil, {analyzetest.WithPcapNG()}} {
		c := analyzetest.New(t, opts...)
		conn := analyzetest.NewTCP(c, c, client4, server4)
		conn.Handshake()
		conn.Data(true, 1448)
		c.UDP(client4, server4, stamp, 1200, analyzetest.TOS(0xb8))
		f, rec := analyzetest.Recorder()
		analyzetest.Run(t, c, analyze.Options{}, f)
		got[i] = rec.Packets
	}
	if len(got[0]) != 5 || len(got[1]) != 5 {
		t.Fatalf("pcap %d packets, pcapng %d, want 5", len(got[0]), len(got[1]))
	}
	for i := range got[0] {
		a, b := got[0][i], got[1][i]
		if a.PayloadLen != b.PayloadLen || a.WireLen != b.WireLen || !a.Time.Equal(b.Time) || a.Flow != b.Flow {
			t.Errorf("packet %d differs: pcap %+v, pcapng %+v", i, a, b)
		}
	}
	udp := got[1][4]
	if !udp.UDP || udp.PayloadLen != 1200 || udp.TOS != 0xb8 || !bytes.Equal(udp.Payload[:20], stamp) {
		t.Fatalf("UDP datagram read back as %+v", udp)
	}
}
