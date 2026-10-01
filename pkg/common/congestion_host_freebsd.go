//go:build freebsd

package common

import (
	"strings"

	"golang.org/x/sys/unix"
)

// ReadCongestionHostInfo reads net.inet.tcp.cc.algorithm (the per-VNET
// default; "cubic" since FreeBSD 14, "newreno" before) and
// net.inet.tcp.cc.available, a table since FreeBSD 13:
//
//	\nCCmod           D PCB count\nnewreno           0\ncubic           * 12\n
//
// (older releases return a comma-separated list; both parse). The TCP
// stack (net.inet.tcp.functions_default: freebsd, rack, bbr) goes in
// Detail: the bbr stack runs its own controller whatever the CC module.
func ReadCongestionHostInfo() CongestionHostInfo {
	h := CongestionHostInfo{Platform: "freebsd", Source: CCSourceUnknown}
	if v, err := unix.Sysctl("net.inet.tcp.cc.algorithm"); err == nil && v != "" {
		h.Default, h.Source, h.Detail = v, CCSourceSystemDefault, "net.inet.tcp.cc.algorithm"
	}
	if v, err := unix.Sysctl("net.inet.tcp.cc.available"); err == nil {
		h.Available = parseFreeBSDAvailable(v)
	}
	if v, err := unix.Sysctl("net.inet.tcp.functions_default"); err == nil && v != "" {
		h.Detail += "; tcp stack " + v
	}
	return h
}

func parseFreeBSDAvailable(v string) []string {
	var out []string
	for _, line := range strings.Split(v, "\n") {
		f := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(f) == 0 || f[0] == "CCmod" {
			continue
		}
		if strings.Contains(line, ",") || len(f) == 1 {
			out = append(out, f...)
			continue
		}
		out = append(out, f[0])
	}
	return out
}
