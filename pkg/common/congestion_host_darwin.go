//go:build darwin

package common

import "golang.org/x/sys/unix"

// ReadCongestionHostInfo reads XNU's selection inputs (bsd/netinet/
// tcp_subr.c tcp_newtcpcb): net.inet.tcp.use_newreno=1 selects NewReno;
// otherwise CUBIC, or Prague when L4S is enabled for the connection
// (net.inet.tcp.l4s, net.inet.tcp.l4s_developer, the interface's L4S mode
// or a per-socket option). Background-class sockets use LEDBAT; netsplain's
// sockets are default class. There is no per-socket query, so the value is
// a default (system-default when the sysctl was read, inferred otherwise).
// The sysctl names come from XNU sources and are untested on a Mac.
func ReadCongestionHostInfo() CongestionHostInfo {
	h := CongestionHostInfo{Platform: "darwin", Default: "cubic", Source: CCSourceInferred,
		Available: []string{"newreno", "cubic", "ledbat", "prague"},
		Detail:    "XNU default; no per-socket query"}
	v, err := unix.SysctlUint32("net.inet.tcp.use_newreno")
	if err != nil {
		return h
	}
	h.Source = CCSourceSystemDefault
	if v != 0 {
		h.Default, h.Detail = "newreno", "net.inet.tcp.use_newreno=1"
		return h
	}
	h.Detail = "net.inet.tcp.use_newreno=0"
	l4s, _ := unix.SysctlUint32("net.inet.tcp.l4s")
	dev, _ := unix.SysctlUint32("net.inet.tcp.l4s_developer")
	if dev == 1 || (l4s == 1 && dev != 2) {
		h.Default, h.Detail = "prague", h.Detail+"; L4S enabled (prague where L4S is negotiated)"
	}
	return h
}
