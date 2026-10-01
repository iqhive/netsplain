//go:build linux

package common

import (
	"os"
	"strings"
)

// ReadCongestionHostInfo reads the network namespace's congestion-control
// sysctls (world-readable; per netns since Linux 4.15, so a containerised
// process may see a different default than the physical host). Available
// lists only registered (loaded) algorithms, not loadable modules.
func ReadCongestionHostInfo() CongestionHostInfo {
	h := CongestionHostInfo{Platform: "linux", Source: CCSourceUnknown}
	if v := readCongestionSysctl("tcp_congestion_control"); v != "" {
		h.Default, h.Source = v, CCSourceSystemDefault
		h.Detail = "net.ipv4.tcp_congestion_control"
	}
	h.Available = splitAlgorithms(readCongestionSysctl("tcp_available_congestion_control"))
	h.Allowed = splitAlgorithms(readCongestionSysctl("tcp_allowed_congestion_control"))
	return h
}

func readCongestionSysctl(name string) string {
	b, err := os.ReadFile("/proc/sys/net/ipv4/" + name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
