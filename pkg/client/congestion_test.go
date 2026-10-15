package client

import (
	"encoding/json"
	"net"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// linkedVersion is module's version in this test binary's build info.
func linkedVersion(module string) string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, d := range bi.Deps {
		if d.Path == module {
			if d.Replace != nil {
				return d.Replace.Version
			}
			return d.Version
		}
	}
	return ""
}

func TestQUICUploadCongestionFromLibrary(t *testing.T) {
	ver := linkedVersion(common.QUICGoModule)
	if ver == "" {
		wantLinkedQUICCongestion(t, "upload without test build info", quicUploadCongestion(common.QUICGoModule), common.CCSideClient)
		return
	}
	cc := quicUploadCongestion(common.QUICGoModule)
	if cc.Algorithm != "newreno" || cc.Source != common.CCSourceLibrary || cc.Side != common.CCSideClient ||
		cc.Detail != "quic-go "+ver || cc.Cell() != "newreno (client)" {
		t.Fatalf("upload congestion %+v (cell %q)", cc, cc.Cell())
	}
}

func TestQUICDownloadCongestion(t *testing.T) {
	sent := &common.CongestionControl{Algorithm: "newreno", Side: common.CCSideClient, Source: common.CCSourceLibrary, Detail: "quic-go v0.62.0"}
	got := quicDownloadCongestion(common.QUICGoModule, &common.TestResult{CongestionControl: sent})
	if got == sent || got.Side != common.CCSideServer || got.Algorithm != "newreno" || got.Source != common.CCSourceLibrary || got.Detail != "quic-go v0.62.0" {
		t.Fatalf("reported value %+v", got)
	}
	if sent.Side != common.CCSideClient {
		t.Fatal("the server's frame was modified in place")
	}

	for _, srv := range []*common.TestResult{nil, {}} {
		old := quicDownloadCongestion(common.QUICGoModule, srv)
		if old.Cell() != "newreno? (server)" || old.Source != common.CCSourceInferred || !strings.Contains(old.Detail, "older server did not report") {
			t.Fatalf("old server fallback %+v (cell %q)", old, old.Cell())
		}
	}
	mp := quicDownloadCongestion(common.MPQUICGoModule, nil)
	if mp.Cell() != "newreno? (server)" || mp.Detail != "server did not report; mp-quic-go uses NewReno" {
		t.Fatalf("MP-QUIC fallback %+v", mp)
	}
}

// The download copies its sender's congestion control and forces the side
// to server. An absent value renders an explicit unknown cell.
func TestApplyClientReceiveWindowCongestion(t *testing.T) {
	req := &common.TestRequest{TestType: common.TCPTest, Size: common.SmallTest, Parallel: 1}
	now := time.Now()
	out := tcpDownloadOutcome{bytesReceived: 1000, recvStart: now, recvEnd: now.Add(time.Second)}

	for name, srv := range map[string]*common.TestResult{"nil frame": nil, "frame without value": {BytesSent: 1000}} {
		down := applyClientReceiveWindow(srv, out, now, req)
		cc := down.CongestionControl
		if cc == nil || cc.Cell() != "unknown (old server)" || cc.Side != common.CCSideServer || cc.Source != common.CCSourceUnknown {
			t.Fatalf("%s: %+v", name, cc)
		}
		raw, _ := json.Marshal(cc)
		if string(raw) != `{"side":"server","source":"unknown","detail":"older server"}` {
			t.Fatalf("%s: JSON %s", name, raw)
		}
	}

	srv := &common.TestResult{CongestionControl: &common.CongestionControl{Algorithm: "bbr", Side: common.CCSideServer, Source: common.CCSourceSocket}}
	down := applyClientReceiveWindow(srv, out, now, req)
	if down.CongestionControl == nil || down.CongestionControl.Cell() != "bbr (server)" {
		t.Fatalf("reported value lost: %+v", down.CongestionControl)
	}
}

// One value per leg: agreeing streams give it, disagreeing streams give
// "mixed" with the per-algorithm counts, streams without one give nil.
func TestAggregateTCPStreamsCongestion(t *testing.T) {
	stream := func(algo string) common.TestResult {
		now := time.Now()
		r := common.TestResult{StartTime: now, EndTime: now.Add(time.Second), BytesSent: 1000, BytesReceived: 1000, MeanThroughput: 1}
		if algo != "" {
			r.CongestionControl = &common.CongestionControl{Algorithm: algo, Side: common.CCSideClient, Source: common.CCSourceSocket}
		}
		return r
	}
	agg := func(streams ...common.TestResult) *common.CongestionControl {
		total := aggregateTCPStreams(streams, nil, common.DirectionUpload, common.TCPTest, common.SmallTest, len(streams), 0)
		return total.CongestionControl
	}
	if cc := agg(stream("cubic"), stream("cubic")); cc == nil || cc.Cell() != "cubic (client)" || cc.Streams != nil {
		t.Fatalf("agreeing streams: %+v", cc)
	}
	cc := agg(stream("cubic"), stream("reno"), stream("cubic"))
	if cc == nil || cc.Algorithm != "mixed" || cc.Detail != "cubic 2, reno 1" || cc.Streams["cubic"] != 2 || cc.Streams["reno"] != 1 {
		t.Fatalf("mixed streams: %+v", cc)
	}
	if cc := agg(stream(""), stream("")); cc != nil {
		t.Fatalf("streams without a value: %+v", cc)
	}

	old := stream("")
	old.CongestionControl = oldServerTCPCongestion()
	total := aggregateTCPStreams([]common.TestResult{old, old}, nil, common.DirectionDownload, common.TCPTest, common.SmallTest, 2, 0)
	if total.CongestionControl.Cell() != "unknown (old server)" {
		t.Fatalf("old-server download: %+v", total.CongestionControl)
	}
}

// applyStreamDiag replaces whatever the server's upload frame decoded with
// this client's own socket value.
func TestApplyStreamDiagSetsClientCongestion(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if peer := <-accepted; peer != nil {
		defer peer.Close()
	}

	result := common.TestResult{CongestionControl: &common.CongestionControl{Algorithm: "bbr", Side: common.CCSideServer, Source: common.CCSourceSocket}}
	applyStreamDiag(&result, conn, 0, tcpDialInfo{})
	cc := result.CongestionControl
	if cc == nil || cc.Side != common.CCSideClient {
		t.Fatalf("upload congestion %+v, want the client's", cc)
	}
	switch name, ok := common.TCPSocketCongestion(conn); {
	case ok:
		if cc.Algorithm != name || cc.Source != common.CCSourceSocket || result.TCPStreams[0].CongestionControl != name {
			t.Fatalf("upload congestion %+v / stream %q, want socket %q", cc, result.TCPStreams[0].CongestionControl, name)
		}

	default:
		host := common.ReadCongestionHostInfo()
		if cc.Algorithm != host.Default || cc.Source != host.Source || result.TCPStreams[0].CongestionControl != "" {
			t.Fatalf("upload congestion %+v, want the host's %+v", cc, host)
		}
	}
}

func TestBBDownlinkCongestion(t *testing.T) {
	if cc := bbDownlinkCongestion(map[string]string{"status": "ready"}); cc.Cell() != "unknown (old server)" {
		t.Fatalf("ack without keys: %+v", cc)
	}
	cc := bbDownlinkCongestion(map[string]string{"status": "ready", "congestion-control": "bbr", "congestion-control-source": "socket"})
	if cc.Cell() != "bbr (server)" || cc.Source != common.CCSourceSocket {
		t.Fatalf("ack with keys: %+v", cc)
	}
	cc = bbDownlinkCongestion(map[string]string{"status": "ready", "congestion-control": "cubic", "congestion-control-source": "inferred"})
	if cc.Cell() != "cubic? (server)" {
		t.Fatalf("inferred ack: %+v", cc)
	}
	cc = bbDownlinkCongestion(map[string]string{"status": "ready", "congestion-control-source": "unknown"})
	if cc.Cell() != "unknown (server)" || cc.Detail == "" {
		t.Fatalf("unreadable server socket: %+v", cc)
	}
}

func TestBBCongestionNoteKeepsFirst(t *testing.T) {
	var n bbCongestionNote
	n.record(func() *common.CongestionControl { return &common.CongestionControl{Algorithm: "cubic"} })
	n.record(func() *common.CongestionControl { return &common.CongestionControl{Algorithm: "reno"} })
	if n.value().Algorithm != "cubic" {
		t.Fatalf("kept %+v", n.value())
	}
	var none *bbCongestionNote
	none.record(func() *common.CongestionControl { t.Fatal("nil note called f"); return nil })
}

// wantLocalTCPCongestion checks a leg's value against what this host's
// sockets report: a socket read on Linux and FreeBSD, the host default or
// inference elsewhere.
func wantLocalTCPCongestion(t *testing.T, what string, cc *common.CongestionControl, side common.CongestionSide) {
	t.Helper()
	if cc == nil || cc.Side != side {
		t.Fatalf("%s = %+v, want side %s", what, cc, side)
	}
	host := common.ReadCongestionHostInfo()
	switch runtime.GOOS {
	case "linux", "freebsd":
		if cc.Source != common.CCSourceSocket || cc.Algorithm == "" {
			t.Fatalf("%s = %+v, want a socket read", what, cc)
		}
	default:
		if cc.Algorithm != host.Default || cc.Source != host.Source {
			t.Fatalf("%s = %+v, want the host's %+v", what, cc, host)
		}
	}
}

func wantLinkedQUICCongestion(t *testing.T, what string, cc *common.CongestionControl, side common.CongestionSide) {
	t.Helper()
	ver := linkedVersion(common.QUICGoModule)
	if cc == nil || cc.Side != side {
		t.Fatalf("%s: %+v", what, cc)
	}
	if ver == "" {
		if cc.Source != common.CCSourceUnknown || cc.Algorithm != "" || cc.Detail != "quic-go not in build info" {
			t.Fatalf("%s: %+v", what, cc)
		}
		return
	}
	if cc.Source != common.CCSourceLibrary || cc.Algorithm != "newreno" || cc.Detail != "quic-go "+ver {
		t.Fatalf("%s: %+v", what, cc)
	}
}
