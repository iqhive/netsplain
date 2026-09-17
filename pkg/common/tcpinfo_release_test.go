package common

import "testing"

// TestKernelReportsTotalRTO: tcpi_total_rto arrived in Linux 6.7; earlier
// (and unparseable) releases must be treated as not reporting it, so a zero
// RTO count is read as unknown rather than as "no timeouts".
func TestKernelReportsTotalRTO(t *testing.T) {
	cases := map[string]bool{
		"6.7.0-example":                true,
		"6.8.0-49-generic":             true,
		"6.7.0":                        true,
		"6.10.3-arch1-1":               true,
		"6.6.32-linuxkit":              false,
		"6.1.0-18-amd64":               false,
		"5.15.0-105-generic":           false,
		"5.14.0-427.13.1.el9_4.x86_64": false,
		"4.19.0":                       false,
		"6":                            false,
		"":                             false,
		"garbage":                      false,
		"6.x":                          false,
		"10.0-rc1":                     true,
	}
	for release, want := range cases {
		if got := kernelReportsTotalRTO(release); got != want {
			t.Errorf("kernelReportsTotalRTO(%q) = %v, want %v", release, got, want)
		}
	}
}
