package bpfmetrics

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ethtoolStringSize  = 32
	ethtoolFeatureSet  = 4 // ETH_SS_FEATURES
	featureLRO         = "rx-lro"
	featureHardwareGRO = "rx-gro-hw"
	featureGRO         = "rx-gro"

	netlinkTypeMask = 0x3fff // NLA_TYPE_MASK: the rest of an attribute's type is flags
)

// device is what an XDP attach to an interface can affect: its own receive
// offloads and those of the devices under it.
type device struct {
	name     string
	kind     string // the kernel's name for a virtual device's type
	features map[string]bool
	lowers   []device
}

// lostOffloads names the offloads the kernel would switch off for good when
// a generic XDP program is attached to d: LRO on d and everything under it,
// and hardware GRO on d alone. It does not switch them back on at detach,
// and some drivers reset the NIC to change them.
func (d device) lostOffloads() []string {
	lost := d.activeLRO()
	if d.features[featureHardwareGRO] {
		lost = append(lost, featureHardwareGRO+" on "+d.name)
	}
	return lost
}

func (d device) activeLRO() []string {
	var on []string
	if d.features[featureLRO] {
		on = append(on, featureLRO+" on "+d.name)
	}
	for _, l := range d.lowers {
		on = append(on, l.activeLRO()...)
	}
	return on
}

// mergesPackets reports whether the kernel runs software GRO on d itself.
// It does so on the device a frame arrives on, so these kinds, which take
// their packets over from the one below, never do, whatever their feature
// says.
func (d device) mergesPackets() bool {
	switch d.kind {
	case "vlan", "macvlan", "ipvlan", "bond", "team", "bridge", "vrf":
		return false
	}
	return d.features[featureGRO]
}

// readDevice reads name and the devices under it. It fails when one of them
// may be where it cannot be read.
func readDevice(name string) (device, error) {
	l, err := readLink(name)
	if err != nil {
		return device{}, err
	}
	// A veth's link is its peer, which is not under it.
	if l.otherNetns && l.kind != "veth" {
		return device{}, fmt.Errorf("%s is linked to another network namespace, and attaching could turn off LRO on a device there", name)
	}
	// After "nsenter --net" /sys still shows the namespace it was mounted
	// in.
	index, err := os.ReadFile(filepath.Join("/sys/class/net", name, "ifindex"))
	if err != nil || strings.TrimSpace(string(index)) != strconv.Itoa(l.index) {
		return device{}, fmt.Errorf("/sys does not show %s of this network namespace, so the devices under it are unknown", name)
	}
	d := device{name: name, kind: l.kind}
	if d.features, err = activeFeatures(name); err != nil {
		return device{}, err
	}
	lowers, err := filepath.Glob(filepath.Join("/sys/class/net", name, "lower_*"))
	if err != nil {
		return device{}, err
	}
	for _, l := range lowers {
		under, err := readDevice(strings.TrimPrefix(filepath.Base(l), "lower_"))
		if err != nil {
			return device{}, err
		}
		d.lowers = append(d.lowers, under)
	}
	return d, nil
}

type deviceLink struct {
	index      int
	kind       string
	otherNetns bool // the device it is linked to is in another namespace
}

// readLink reads name's entry from the kernel's list of interfaces.
func readLink(name string) (deviceLink, error) {
	data, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return deviceLink{}, fmt.Errorf("listing the interfaces: %w", err)
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return deviceLink{}, fmt.Errorf("listing the interfaces: %w", err)
	}
	for _, m := range messages {
		if m.Header.Type != unix.RTM_NEWLINK {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return deviceLink{}, fmt.Errorf("listing the interfaces: %w", err)
		}
		l := deviceLink{index: int(int32(binary.NativeEndian.Uint32(m.Data[4:])))} // ifinfomsg.ifi_index
		found := false
		for _, a := range attrs {
			switch a.Attr.Type & netlinkTypeMask {
			case unix.IFLA_IFNAME:
				found = unix.ByteSliceToString(a.Value) == name
			case unix.IFLA_LINK_NETNSID:
				l.otherNetns = true
			case unix.IFLA_LINKINFO:
				l.kind = linkKind(a.Value)
			}
		}
		if found {
			return l, nil
		}
	}
	return deviceLink{}, fmt.Errorf("no interface %s in this network namespace", name)
}

// linkKind finds IFLA_INFO_KIND among the attributes in an IFLA_LINKINFO.
func linkKind(info []byte) string {
	for len(info) >= unix.SizeofRtAttr {
		size := int(binary.NativeEndian.Uint16(info))
		if size < unix.SizeofRtAttr || size > len(info) {
			return ""
		}
		if binary.NativeEndian.Uint16(info[2:])&netlinkTypeMask == unix.IFLA_INFO_KIND {
			return unix.ByteSliceToString(info[unix.SizeofRtAttr:size])
		}
		info = info[min((size+3)&^3, len(info)):]
	}
	return ""
}

// activeFeatures are the device features that are on, by ethtool's names.
func activeFeatures(name string) (map[string]bool, error) {
	info := make([]byte, 20) // struct ethtool_sset_info with one count
	binary.NativeEndian.PutUint32(info, unix.ETHTOOL_GSSET_INFO)
	binary.NativeEndian.PutUint64(info[8:], 1<<ethtoolFeatureSet)
	if err := ethtool(name, info); err != nil {
		return nil, err
	}
	count := int(binary.NativeEndian.Uint32(info[16:]))
	if count == 0 {
		return nil, errors.New("the kernel lists no device features")
	}

	names := make([]byte, 12+count*ethtoolStringSize)
	binary.NativeEndian.PutUint32(names, unix.ETHTOOL_GSTRINGS)
	binary.NativeEndian.PutUint32(names[4:], ethtoolFeatureSet)
	binary.NativeEndian.PutUint32(names[8:], uint32(count))
	if err := ethtool(name, names); err != nil {
		return nil, err
	}

	blocks := (count + 31) / 32
	state := make([]byte, 8+blocks*16) // per block: available, requested, active, never changed
	binary.NativeEndian.PutUint32(state, unix.ETHTOOL_GFEATURES)
	binary.NativeEndian.PutUint32(state[4:], uint32(blocks))
	if err := ethtool(name, state); err != nil {
		return nil, err
	}
	on := map[string]bool{}
	for i := range count {
		active := binary.NativeEndian.Uint32(state[8+i/32*16+8:])
		if active&(1<<(i%32)) != 0 {
			on[unix.ByteSliceToString(names[12+i*ethtoolStringSize:][:ethtoolStringSize])] = true
		}
	}
	return on, nil
}

// ifreqPointer and ifreqData are struct ifreq with its union holding a
// pointer and plain data. They are separate types because the garbage
// collector must never find an address's bytes in a pointer field.
type ifreqPointer struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [16]byte
}

type ifreqData struct {
	name [unix.IFNAMSIZ]byte
	data [24]byte
}

func ethtool(name string, buf []byte) error {
	ifname, err := interfaceName(name)
	if err != nil {
		return err
	}
	req := ifreqPointer{name: ifname, data: unsafe.Pointer(&buf[0])}
	err = interfaceIoctl(unix.SIOCETHTOOL, unsafe.Pointer(&req))
	runtime.KeepAlive(buf)
	return err
}

// interfaceLinkType is the device's ARPHRD_ type.
func interfaceLinkType(name string) (uint16, error) {
	ifname, err := interfaceName(name)
	if err != nil {
		return 0, err
	}
	req := ifreqData{name: ifname}
	if err := interfaceIoctl(unix.SIOCGIFHWADDR, unsafe.Pointer(&req)); err != nil {
		return 0, err
	}
	return binary.NativeEndian.Uint16(req.data[:]), nil
}

func interfaceName(name string) ([unix.IFNAMSIZ]byte, error) {
	var b [unix.IFNAMSIZ]byte
	if len(name) >= len(b) {
		return b, fmt.Errorf("invalid interface name %q", name)
	}
	copy(b[:], name)
	return b, nil
}

func interfaceIoctl(cmd uintptr, req unsafe.Pointer) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), cmd, uintptr(req)); errno != 0 {
		return errno
	}
	return nil
}
