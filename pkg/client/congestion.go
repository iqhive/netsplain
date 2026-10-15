package client

import "github.com/iqhive/netsplain/pkg/common"

// quicUploadCongestion is the congestion control of a QUIC or MP-QUIC
// upload leg, whose sender is this client running module's controller.
// The caller assigns it over whatever the server's upload frame decoded:
// the server is that leg's receiver, so a value it sent would be wrong.
func quicUploadCongestion(module string) *common.CongestionControl {
	return common.QUICCongestion(module, common.CCSideClient)
}

// quicDownloadCongestion reports the server frame's congestion control.
// If absent, it infers the pinned transport's controller and labels the
// source and reason so the result remains distinct from a server report.
func quicDownloadCongestion(module string, srv *common.TestResult) *common.CongestionControl {
	if srv != nil && srv.CongestionControl != nil {
		cc := *srv.CongestionControl
		cc.Side = common.CCSideServer
		return &cc
	}
	detail := "older server did not report; assuming the default NewReno controller"
	if module == common.MPQUICGoModule {
		detail = "server did not report; mp-quic-go uses NewReno"
	}
	return &common.CongestionControl{
		Algorithm: "newreno",
		Side:      common.CCSideServer,
		Source:    common.CCSourceInferred,
		Detail:    detail,
	}
}

// oldServerTCPCongestion is the download-leg value when the server's result
// frame (or a bufferbloat ready ack) carried no congestion control: a
// server that reports always sends one, with Source unknown and a reason
// when it could not read its socket, so nil means a server that predates
// the field. Its algorithm is invisible from here.
func oldServerTCPCongestion() *common.CongestionControl {
	return &common.CongestionControl{
		Side:   common.CCSideServer,
		Source: common.CCSourceUnknown,
		Detail: common.DetailOlderServer,
	}
}
