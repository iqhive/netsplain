//go:build !linux && !freebsd && !darwin && !windows

package common

import "runtime"

// ReadCongestionHostInfo knows nothing on other platforms. (OpenBSD has a
// fixed NewReno; NetBSD exposes net.inet.tcp.congctl.selected; illumos has
// TCP_CONGESTION; none is a release target.)
func ReadCongestionHostInfo() CongestionHostInfo {
	return CongestionHostInfo{Platform: runtime.GOOS, Source: CCSourceUnknown, Detail: "no congestion-control query on " + runtime.GOOS}
}
