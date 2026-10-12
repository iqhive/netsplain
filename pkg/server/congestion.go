// Package server accepts measurement sessions and reports receiver-side results.
package server

import "github.com/iqhive/netsplain/pkg/common"

// annotateQUICCongestion sets the congestion control of a QUIC result
// frame the server is about to send: the library controller of module
// (common.QUICGoModule or common.MPQUICGoModule) on the download leg, which
// this server sends; nothing on the upload leg.
func annotateQUICCongestion(module string, dir common.Direction, r *common.TestResult) {
	if r == nil || dir != common.DirectionDownload {
		return
	}
	r.CongestionControl = common.QUICCongestion(module, common.CCSideServer)
}

func congestionHostInfo() *common.CongestionHostInfo {
	h := common.ReadCongestionHostInfo()
	h.QUIC = common.QUICCongestion(common.QUICGoModule, common.CCSideServer)
	return &h
}

// tcpCongestionAck is the download-mode ready ack's congestion keys for
// the server's sending socket ("congestion-control" and
// "congestion-control-source"): string values only, because callers
// decode that ack as a map[string]string, and only the non-empty ones.
func tcpCongestionAck(ack map[string]string, cc *common.CongestionControl) {
	if cc == nil {
		return
	}
	if cc.Algorithm != "" {
		ack["congestion-control"] = cc.Algorithm
	}
	if cc.Source != "" {
		ack["congestion-control-source"] = string(cc.Source)
	}
}
