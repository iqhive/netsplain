package common

import (
	"runtime/debug"
	"sync"
)

const QUICGoModule = "github.com/quic-go/quic-go"

var quicCongestionReviewed = map[string]map[string]string{
	QUICGoModule: {"v0.62.0": "newreno"},
}

var quicCongestionDetail = map[string]string{}

var quicCongestionLastKnown = map[string]string{QUICGoModule: "newreno"}

// quicBuildDeps lists the modules the toolchain stamped into this binary.
// It only holds modules actually linked: a test binary of a package that
// does not import quic-go has no entry for it. A variable so tests can
// inject a dependency set.
var quicBuildDeps = sync.OnceValue(func() map[string]*debug.Module {
	deps := map[string]*debug.Module{}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return deps
	}
	for _, d := range bi.Deps {
		deps[d.Path] = d
	}
	return deps
})

func QUICCongestion(module string, side CongestionSide) *CongestionControl {
	cc := &CongestionControl{Side: side, Source: CCSourceUnknown}
	d := quicBuildDeps()[module]
	if d == nil {
		cc.Detail = shortQUICModule(module) + " not in build info"
		return cc
	}
	version := d.Version
	if d.Replace != nil {
		version = d.Replace.Version
	}
	name := shortQUICModule(module)
	if algo, ok := quicCongestionReviewed[module][version]; ok && version != "" {
		cc.Algorithm, cc.Source = algo, CCSourceLibrary
		cc.Detail = name + " " + version
		if extra := quicCongestionDetail[module]; extra != "" {
			cc.Detail += ", " + extra
		}
		return cc
	}
	cc.Algorithm, cc.Source = quicCongestionLastKnown[module], CCSourceInferred
	switch {
	case d.Replace != nil && version == "":
		cc.Detail = name + " replaced by " + d.Replace.Path + "; not reviewed"
	default:
		cc.Detail = name + " " + version + " not reviewed"
	}
	return cc
}

func shortQUICModule(module string) string {
	switch module {
	case QUICGoModule:
		return "quic-go"
	}
	return module
}
