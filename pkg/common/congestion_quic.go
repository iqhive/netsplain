package common

import (
	"runtime/debug"
	"sync"
)

// QUIC library module paths whose congestion controller netsplain reports:
// quic-go runs the standard QUIC test, the mp-quic-go transport
// the MP-QUIC test.
const (
	QUICGoModule   = "github.com/quic-go/quic-go"
	MPQUICGoModule = "github.com/qoke/mp-quic-go"
)

// quicCongestionReviewed records the controllers of the pinned transports.
// Source review checks internal/ackhandler/sent_packet_handler.go: both build
// a Reno sender, mp-quic-go through NewCubicSender's reno argument and quic-go
// through NewRenoSender. quic-go's Config.CongestionControl can select Prague
// instead; netsplain leaves it at the NewReno default. The MP-QUIC transport
// has an uncoupled controller for each path. OLIA is not enabled.
// TestQUICCongestionTableCoversGoMod requires review when either pin changes.
var quicCongestionReviewed = map[string]map[string]string{
	QUICGoModule:   {"v0.67.0": "newreno"},
	MPQUICGoModule: {"v0.3.1": "newreno"},
}

const mpquicPerPath = "one uncoupled controller per path"

// quicCongestionDetail describes the pinned transport's multipath controller.
var quicCongestionDetail = map[string]map[string]string{
	MPQUICGoModule: {"v0.3.1": mpquicPerPath},
}

// quicCongestionLastKnown is a module's algorithm at its newest reviewed
// version, reported as inferred for an unreviewed one.
var quicCongestionLastKnown = map[string]string{QUICGoModule: "newreno", MPQUICGoModule: "newreno"}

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

// QUICCongestion reports the controller the QUIC library module linked
// into this binary uses for side's sender, from the module version in the
// binary's build info and the reviewed table above: Source library at a
// reviewed version, inferred (last known algorithm) at an unreviewed one,
// unknown when the module is not linked.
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
		if extra := quicCongestionDetail[module][version]; extra != "" {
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
	case MPQUICGoModule:
		return "mp-quic-go"
	}
	return module
}
