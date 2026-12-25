//go:build linux && cgo

package pcap

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"github.com/google/gopacket/pcap"
	"golang.org/x/sys/unix"
)

// listInterfaces asks the kernel for this host's interfaces, those that are
// up first. sysfs would answer for the network namespace it was mounted in,
// which need not be this process's. libpcap makes a device of its own of an
// address with a label, such as eth0:vip, and has the kernel look for
// Bluetooth and others every time it is asked.
func listInterfaces() ([]pcap.Interface, map[string]link, error) {
	addresses, err := linkAddresses()
	if err != nil {
		return nil, nil, err
	}
	msgs, err := dumpAll(syscall.RTM_GETLINK)
	if err != nil {
		return nil, nil, err
	}
	var devices []pcap.Interface
	links := map[string]link{}
	names := map[int]string{}
	nics := map[string]int{}
	for i := range msgs {
		if msgs[i].Header.Type != syscall.RTM_NEWLINK || len(msgs[i].Data) < syscall.SizeofIfInfomsg {
			continue
		}
		d, l, nic, err := parseLink(&msgs[i])
		if err != nil {
			return nil, nil, err
		}
		d.Addresses = addresses[l.index]
		devices = append(devices, d)
		if nic >= 0 {
			nics[d.Name] = nic
		}
		names[l.index] = d.Name
		links[d.Name] = l
	}
	for name, index := range nics {
		l := links[name]
		l.nic = names[index]
		l.direct = l.direct && l.nic != ""
		links[name] = l
	}
	up, down := []pcap.Interface{}, []pcap.Interface{}
	for _, d := range devices {
		if links[d.Name].down {
			down = append(down, d)
			continue
		}
		up = append(up, d)
	}
	return append(up, down...), links, nil
}

// parseLink reads one interface of the kernel's answer. nic is the number of
// the one that a macvlan or ipvlan is on, 0 if that is out of reach, and
// negative for other interfaces.
func parseLink(m *syscall.NetlinkMessage) (d pcap.Interface, l link, nic int, err error) {
	attrs, err := syscall.ParseNetlinkRouteAttr(m)
	if err != nil {
		return d, l, 0, err
	}
	// struct ifinfomsg: the index is at 4, the flags at 8.
	flags := number(m.Data[8:])
	l = link{index: number(m.Data[4:]), down: flags&unix.IFF_UP == 0}
	if flags&unix.IFF_LOOPBACK != 0 {
		d.Flags = pcapIfLoopback
	}
	var kind string
	var below int
	var elsewhere bool
	for _, a := range attrs {
		switch a.Attr.Type {
		case unix.IFLA_IFNAME:
			d.Name = cString(a.Value)
		case unix.IFLA_LINK:
			below = number(a.Value)
		case unix.IFLA_LINK_NETNSID:
			elsewhere = true
		case unix.IFLA_LINKINFO:
			info := nestedAttributes(a.Value)
			own := nestedAttributes(info[unix.IFLA_INFO_DATA])
			kind = cString(info[unix.IFLA_INFO_KIND])
			master := cString(info[unix.IFLA_INFO_SLAVE_KIND])
			l.port = master != "" && master != "vrf"
			// struct ifla_vlan_flags begins with the flags. Without any there
			// is none.
			id, tagged := own[unix.IFLA_VLAN_ID], number(own[unix.IFLA_VLAN_FLAGS])&vlanReorderHeader == 0
			switch {
			case kind == "vrf":
				l.vrf = uint32(number(own[unix.IFLA_VRF_TABLE]))
			case kind == "vlan" && tagged && len(id) == 2:
				l.vlan = binary.NativeEndian.Uint16(id)
			}
			mode := own[unix.IFLA_IPVLAN_MODE]
			l.direct = isIPVLAN(kind) && len(mode) == 2 && binary.NativeEndian.Uint16(mode) == ipvlanModeL2
		}
	}
	switch {
	case elsewhere:
		// In a container the NIC is out of reach, and its number can be that
		// of another interface.
		return d, l, 0, nil
	case isIPVLAN(kind) || kind == "macvlan" || kind == "macvtap":
		return d, l, below, nil
	}
	return d, l, -1, nil
}

// These are IPVLAN_MODE_L2 in linux/if_link.h and VLAN_FLAG_REORDER_HDR in
// linux/if_vlan.h.
const (
	ipvlanModeL2      = 0
	vlanReorderHeader = 1
)

// number reads the 32 bits that a value begins with, 0 for a shorter one.
func number(b []byte) int {
	if len(b) < 4 {
		return 0
	}
	return int(binary.NativeEndian.Uint32(b))
}

func isIPVLAN(kind string) bool { return kind == "ipvlan" || kind == "ipvtap" }

// linkAddresses returns the addresses of the interfaces, by number.
func linkAddresses() (map[int][]pcap.InterfaceAddress, error) {
	msgs, err := dumpAll(syscall.RTM_GETADDR)
	if err != nil {
		return nil, err
	}
	addresses := map[int][]pcap.InterfaceAddress{}
	for i := range msgs {
		if msgs[i].Header.Type != syscall.RTM_NEWADDR || len(msgs[i].Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msgs[i])
		if err != nil {
			return nil, err
		}
		var ip net.IP
		for _, a := range attrs {
			// On a point-to-point link IFA_ADDRESS is the other end's.
			if a.Attr.Type == unix.IFA_LOCAL || (a.Attr.Type == unix.IFA_ADDRESS && ip == nil) {
				ip = a.Value
			}
		}
		// struct ifaddrmsg: the interface is at 4.
		index := number(msgs[i].Data[4:])
		addresses[index] = append(addresses[index], pcap.InterfaceAddress{IP: ip})
	}
	return addresses, nil
}

// dumpAll reads all interfaces or addresses. The kernel marks an answer that
// can lack some, because they changed meanwhile. On a host where they always
// change the last one has to do.
func dumpAll(kind int) (msgs []syscall.NetlinkMessage, err error) {
	for range 3 {
		rib, err := syscall.NetlinkRIB(kind, syscall.AF_UNSPEC)
		if err != nil {
			return nil, err
		}
		if msgs, err = syscall.ParseNetlinkMessage(rib); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(msgs, func(m syscall.NetlinkMessage) bool { return m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 }) {
			break
		}
	}
	return msgs, nil
}

func cString(b []byte) string { return strings.TrimRight(string(b), "\x00") }

// nestedAttributes splits the value of an attribute that holds others.
func nestedAttributes(b []byte) map[uint16][]byte {
	attrs := map[uint16][]byte{}
	for len(b) >= unix.SizeofRtAttr {
		size := int(binary.NativeEndian.Uint16(b))
		if size < unix.SizeofRtAttr || size > len(b) {
			break
		}
		attrs[binary.NativeEndian.Uint16(b[2:])] = b[unix.SizeofRtAttr:size]
		b = b[min(aligned(size), len(b)):]
	}
	return attrs
}

// aligned rounds a size up to where netlink puts what comes next.
func aligned(size int) int { return (size + 3) &^ 3 }

// hasRoute reports whether the host sends to others through an interface.
// Every interface has a route to its IPv6 link-local addresses. The kernel
// cannot pick out the routes of one before Linux 4.20, and hasRoute then
// reports false.
func hasRoute(index int) bool {
	found := false
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		request := routeRequest(unix.NLM_F_DUMP, unix.RtMsg{Family: family, Type: unix.RTN_UNICAST})
		request = withAttribute(request, unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(index)))
		_ = askKernel(request, true, func(r route) bool {
			found = !r.to.Addr().IsLinkLocalUnicast() && !r.to.Addr().IsMulticast()
			return !found
		})
		if found {
			break
		}
	}
	return found
}

// routesToHost returns what the host accepts packets for: the addresses of its
// interfaces, and all else that has a route to it (ip route add local). The
// kernel cannot pick out these routes before Linux 4.20, and none are returned.
func routesToHost() []netip.Prefix {
	var to []netip.Prefix
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		request := routeRequest(unix.NLM_F_DUMP, unix.RtMsg{Family: family, Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL})
		_ = askKernel(request, true, func(r route) bool {
			to = append(to, r.to)
			return true
		})
	}
	return to
}

// lookUpRoute asks the kernel how it would send a packet to dst. src and via,
// the number of the interface to leave by, can be left out. With all, the
// answer is the whole route, and not only what holds for this packet.
func lookUpRoute(src, dst netip.Addr, via int, all bool) (route, error) {
	ask := unix.RtMsg{Family: unix.AF_INET, Dst_len: uint8(dst.BitLen()), Src_len: uint8(src.BitLen())}
	if dst.Is6() {
		ask.Family = unix.AF_INET6
	}
	if all {
		ask.Flags = unix.RTM_F_FIB_MATCH
	}
	request := withAttribute(routeRequest(0, ask), unix.RTA_DST, dst.AsSlice())
	if src.IsValid() {
		request = withAttribute(request, unix.RTA_SRC, src.AsSlice())
	}
	if via != 0 {
		request = withAttribute(request, unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(via)))
	}

	var found route
	if err := askKernel(request, false, func(r route) bool { found = r; return false }); err != nil {
		return route{}, fmt.Errorf("no route to %s: %w", dst, err)
	}
	return found, nil
}

func parseRoute(m *syscall.NetlinkMessage) (route, error) {
	attrs, err := syscall.ParseNetlinkRouteAttr(m)
	if err != nil {
		return route{}, err
	}
	// struct rtmsg: the family is at 0, the length of the prefix at 1, the
	// type at 7.
	to := netip.IPv4Unspecified()
	if m.Data[0] == unix.AF_INET6 {
		to = netip.IPv6Unspecified()
	}
	r := route{toHost: m.Data[7] == unix.RTN_LOCAL}
	for _, a := range attrs {
		switch a.Attr.Type {
		case unix.RTA_DST:
			if ip, ok := netip.AddrFromSlice(a.Value); ok {
				to = ip
			}
		case unix.RTA_OIF:
			r.interfaces = append(r.interfaces, number(a.Value))
		case unix.RTA_MULTIPATH:
			// struct rtnexthop: the length is at 0, the interface at 4.
			for hops := a.Value; len(hops) >= unix.SizeofRtNexthop; {
				r.interfaces = append(r.interfaces, number(hops[4:]))
				size := max(aligned(int(binary.NativeEndian.Uint16(hops))), unix.SizeofRtNexthop)
				hops = hops[min(size, len(hops)):]
			}
		}
	}
	r.to = netip.PrefixFrom(to, int(m.Data[1]))
	return r, nil
}

// routeRequest starts a request for routes, which withAttribute adds to.
func routeRequest(flags uint16, ask unix.RtMsg) []byte {
	header := unix.NlMsghdr{Len: unix.SizeofNlMsghdr + unix.SizeofRtMsg, Type: unix.RTM_GETROUTE, Flags: unix.NLM_F_REQUEST | flags}
	msg, _ := binary.Append(nil, binary.NativeEndian, header) // it only fails for a type without a fixed size
	msg, _ = binary.Append(msg, binary.NativeEndian, ask)
	return msg
}

func withAttribute(msg []byte, kind uint16, value []byte) []byte {
	msg = binary.NativeEndian.AppendUint16(msg, uint16(unix.SizeofRtAttr+len(value)))
	msg = binary.NativeEndian.AppendUint16(msg, kind)
	msg = append(msg, value...)
	binary.NativeEndian.PutUint32(msg, uint32(len(msg)))
	return msg
}

// maxNetlinkAnswer is the most the kernel puts into one answer.
const maxNetlinkAnswer = 32 << 10

// askKernel sends a request for routes and passes each one of the answer to
// visit, until it returns false. strict has the kernel heed all that the
// request says, and not only the address family.
func askKernel(request []byte, strict bool, visit func(route) (more bool)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	if strict {
		if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1); err != nil {
			return err
		}
	}
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	answer := make([]byte, maxNetlinkAnswer)
	for {
		n, _, err := unix.Recvfrom(fd, answer, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(answer[:n])
		if err != nil {
			return err
		}
		for i := range msgs {
			switch m := &msgs[i]; {
			case m.Header.Type == unix.NLMSG_DONE:
				return nil
			case m.Header.Type == unix.NLMSG_ERROR && len(m.Data) >= 4:
				return syscall.Errno(-int32(number(m.Data)))
			case m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg:
				return fmt.Errorf("unexpected netlink message %d", m.Header.Type)
			}
			r, err := parseRoute(&msgs[i])
			if err != nil {
				return err
			}
			if !visit(r) {
				return nil
			}
		}
	}
}

// boundInterface returns the number of the interface that this process's new
// sockets are bound to, 0 for none. "ip vrf exec" binds them to the VRF.
func boundInterface() int {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0
	}
	defer unix.Close(fd)
	name, err := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	if err != nil || name == "" {
		return 0
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0
	}
	return iface.Index
}
