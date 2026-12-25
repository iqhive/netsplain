//go:build linux && cgo

package pcap

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/google/gopacket/pcap"
	"golang.org/x/sys/unix"
)

// A host can have more interfaces without an address than there is time to ask
// about. The next scan goes on with the others.
func TestFindRoutedTakesTurns(t *testing.T) {
	var devices []pcap.Interface
	links := map[string]link{}
	for i := range 50_000 {
		name := fmt.Sprintf("none%d", i)
		devices = append(devices, fakeDevice(name, 0))
		links[name] = link{index: 1<<20 + i} // there is none, and the kernel says so
	}
	first := findRouted(devices, links, nil)
	second := findRouted(devices, links, first)
	var asked, again, others int
	for index, answer := range second {
		switch before := first[index].asked; {
		case before.IsZero() && !answer.asked.IsZero():
			others++
		case !before.IsZero():
			asked++
			if !answer.asked.Equal(before) {
				again++
			}
		}
	}
	if asked == 0 || asked+others >= len(devices) {
		t.Fatalf("asked about %d interfaces, then %d, of %d; want a part of them each time", asked, others, len(devices))
	}
	if again > 0 || others == 0 {
		t.Errorf("the second scan asks about %d again and %d others, want only others", again, others)
	}
}

// It takes a while to ask the kernel about many addresses again. The old view
// judges the packets that come in meanwhile.
func TestNewHostViewTakesOverAfterTheQuestions(t *testing.T) {
	old := newHostViews(&hostView{}, &hostView{})
	for i := range maxAsked {
		old.asked[netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})] = true
	}
	var after, took time.Duration
	for range 5 { // on a busy host this test can have to wait before it looks at the time
		began := time.Now()
		next := old.followedBy(&hostView{})
		took = time.Since(began)
		if after = next.since.Sub(began); after >= took {
			return
		}
	}
	t.Errorf("the new view takes over after %v, and the questions took %v", after, took)
}

// Nothing says how long the attributes of an answer are, and the kernel of a
// later version can have other ideas.
func TestNetlinkAttributesCanBeShort(t *testing.T) {
	attribute := func(kind uint16, value []byte) []byte {
		b := binary.NativeEndian.AppendUint16(nil, uint16(unix.SizeofRtAttr+len(value)))
		b = binary.NativeEndian.AppendUint16(b, kind)
		return append(append(b, value...), make([]byte, aligned(len(value))-len(value))...)
	}
	for size := range 5 {
		value := make([]byte, size)
		for kind, own := range map[string]uint16{"vlan": unix.IFLA_VLAN_ID, "vrf": unix.IFLA_VRF_TABLE, "ipvlan": unix.IFLA_IPVLAN_MODE} {
			data := append(attribute(own, value), attribute(unix.IFLA_VLAN_FLAGS, value)...)
			info := append(attribute(unix.IFLA_INFO_KIND, []byte(kind)), attribute(unix.IFLA_INFO_DATA, data)...)
			m := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWLINK}, Data: make([]byte, syscall.SizeofIfInfomsg)}
			m.Data = append(m.Data, attribute(unix.IFLA_LINK, value)...)
			m.Data = append(m.Data, attribute(unix.IFLA_LINKINFO, info)...)
			if _, _, _, err := parseLink(&m); err != nil {
				t.Errorf("%s with %d bytes: %v", kind, size, err)
			}
		}
		m := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWROUTE}, Data: make([]byte, syscall.SizeofRtMsg)}
		for _, kind := range []uint16{unix.RTA_DST, unix.RTA_OIF, unix.RTA_MULTIPATH} {
			m.Data = append(m.Data, attribute(kind, value)...)
		}
		if _, err := parseRoute(&m); err != nil {
			t.Errorf("route with %d bytes: %v", size, err)
		}
	}
}
