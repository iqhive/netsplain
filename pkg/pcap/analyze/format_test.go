package analyze_test

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Every analyzer formats shares with FormatPercent, so its rules are the
// report's: two decimals below 10%, one from 10%, and a nonzero share that
// would round to nothing is "<0.01%", never "0.00%".
func TestFormatPercent(t *testing.T) {
	for _, tc := range []struct {
		share float64
		want  string
	}{
		{0, "0.00%"},
		{0.00001, "<0.01%"},
		{0.0004, "0.04%"},
		{0.0244, "2.44%"},
		{0.098, "9.80%"},
		{0.1, "10.0%"},
		{1, "100.0%"},
	} {
		if got := analyze.FormatPercent(tc.share); got != tc.want {
			t.Errorf("FormatPercent(%v) = %q, want %q", tc.share, got, tc.want)
		}
	}
}
