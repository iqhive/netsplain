package common

import (
	"runtime"
	"testing"
)

// Every platform's host reader must name its platform and say how it knows
// (or that it does not); this compiles and runs on each release target.
func TestReadCongestionHostInfoShape(t *testing.T) {
	h := ReadCongestionHostInfo()
	if h.Platform != runtime.GOOS {
		t.Errorf("platform %q on %s", h.Platform, runtime.GOOS)
	}
	switch h.Source {
	case CCSourceSystemDefault, CCSourceInferred:
		if h.Default == "" && runtime.GOOS != "windows" {
			t.Errorf("source %s with no default: %+v", h.Source, h)
		}
	case CCSourceUnknown:
		if h.Default != "" {
			t.Errorf("unknown source with default %q", h.Default)
		}
	default:
		t.Errorf("unexpected host source %q", h.Source)
	}
	if h.Default != "" {
		cc := &CongestionControl{Algorithm: h.Default, Side: CCSideClient, Source: h.Source}
		if n := len([]rune(cc.Cell())); n > CongestionCellMaxRunes {
			t.Errorf("host default cell %q is %d runes", cc.Cell(), n)
		}
	}
}
