//go:build windows

package common

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// windowsCubicBuild is Windows 10 1709 (Fall Creators Update); Server 2019
// is build 17763. CUBIC is the Internet template's default from there on
// (stated by Microsoft's networking posts; not re-verified here).
const windowsCubicBuild = 16299

// ReadCongestionHostInfo infers the default from the OS build: Windows has
// no per-socket query, and the documented one (MSFT_NetTCPSetting
// CongestionProvider, Get-NetTCPSetting) needs WMI/PowerShell, which is
// too slow and heavy for a per-run read. A template or transport filter
// (Datacenter/DCTCP, BBR2 on Windows 11) is not visible this way, so the
// value is always marked inferred.
func ReadCongestionHostInfo() CongestionHostInfo {
	_, _, build := windows.RtlGetNtVersionNumbers()
	build &= 0xffff
	h := CongestionHostInfo{Platform: "windows", Source: CCSourceInferred}
	switch {
	case build >= windowsCubicBuild:
		h.Default = "cubic"
		h.Detail = fmt.Sprintf("Windows build %d default; Get-NetTCPSetting shows template overrides", build)

	default:
		h.Detail = fmt.Sprintf("Windows build %d predates the CUBIC default (CTCP or NewReno by template)", build)
	}
	return h
}
