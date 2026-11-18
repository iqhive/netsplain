package server

import (
	"runtime"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/version"
)

// listenerCaps records what Start managed to set up, for the ServerInfo a
// probe reply advertises. Start stores a fresh value before the accept
// loops run and Stop clears it; handlers read it without taking s.mu,
// which Start holds for the whole (key-generating) start-up.
type listenerCaps struct {
	// fastOpenTCP / fastOpenTLS: TCP_FASTOPEN was applied to the listener.
	fastOpenTCP bool
	fastOpenTLS bool
	// savedSYN: TCP_SAVE_SYN was applied to the TCP listener, so
	// ServerConnInfo.SYN is filled for its connections.
	savedSYN bool
	// hostCounters: this host's IP/TCP counters are readable, so
	// ServerConnInfo.Host is filled.
	hostCounters bool
	// tlsPort is the TLS listener's port; 0 when it is not running.
	tlsPort int
	// mpquicPort is the MP-QUIC listener's UDP port; 0 when it is not
	// running (SetMPQUIC not called, or it failed to start).
	mpquicPort int
}

// serverInfo describes this server for a probe reply that asked for it
// (common.ProbeRequest.WantInfo). conn is the probe connection's own view,
// so the client sees its SYN exactly as it arrived here.
//
// The kernel's TCP Fast Open settings are re-read for every probe (a few
// tens of microseconds) so fixing the sysctl shows up without a restart.
func (s *Server) serverInfo(conn *common.ServerConnInfo) *common.ServerInfo {
	info := &common.ServerInfo{
		ProtocolVersion: common.ServerProtocolVersion,
		Version:         version.Version(),
		OS:              runtime.GOOS,
		FastOpen:        common.ReadFastOpenHostInfo(),
		Capabilities:    []string{common.CapServerConn},
		Conn:            conn,
		Congestion:      congestionHostInfo(),
	}
	if info.Congestion != nil {
		info.Capabilities = append(info.Capabilities, common.CapCongestion)
	}
	if caps := s.caps.Load(); caps != nil {
		info.FastOpenTCPListener = caps.fastOpenTCP
		info.FastOpenTLSListener = caps.fastOpenTLS
		info.TLSPort = caps.tlsPort
		if caps.savedSYN {
			info.Capabilities = append(info.Capabilities, common.CapSavedSYN)
		}
		if caps.hostCounters {
			info.Capabilities = append(info.Capabilities, common.CapHostCounters)
		}
		if caps.mpquicPort != 0 {
			info.MPQUICPort = caps.mpquicPort
			info.Capabilities = append(info.Capabilities, common.CapMPQUIC)
		}
	}
	return info
}
