package server

import (
	"runtime"
	"runtime/debug"
	"sync"

	"github.com/iqhive/netsplain/pkg/common"
)

type listenerCaps struct {
	fastOpenTCP bool
	fastOpenTLS bool

	savedSYN bool

	hostCounters bool

	tlsPort int
}

var buildVersion = sync.OnceValue(func() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return ""
	}
	return bi.Main.Version
})

func (s *Server) serverInfo(conn *common.ServerConnInfo) *common.ServerInfo {
	info := &common.ServerInfo{
		ProtocolVersion: common.ServerProtocolVersion,
		Version:         buildVersion(),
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
	}
	return info
}
