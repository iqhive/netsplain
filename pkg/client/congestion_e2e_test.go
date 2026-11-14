package client

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// shortBidirTCP is a one-second bidirectional run with two streams.
func shortBidirTCP() common.TCPTestParams {
	return common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 2, Duration: 1}
}

// checkTCPCongestion asserts a bidirectional TCP/TLS result reports both
// senders: the client on the upload leg and per stream, the server on the
// download leg and in each stream's server view.
func checkTCPCongestion(t *testing.T, r *common.TestResult) {
	t.Helper()
	if r.Download == nil {
		t.Fatalf("no download leg (DownloadError %q)", r.DownloadError)
	}
	wantLocalTCPCongestion(t, "upload", r.CongestionControl, common.CCSideClient)
	wantLocalTCPCongestion(t, "download", r.Download.CongestionControl, common.CCSideServer)
	if len(r.TCPStreams) == 0 {
		t.Fatal("no per-stream diagnostics")
	}
	for i, d := range r.TCPStreams {
		if r.CongestionControl.Source == common.CCSourceSocket && d.CongestionControl != r.CongestionControl.Algorithm {
			t.Errorf("TCPStreams[%d].CongestionControl = %q, want %q", i, d.CongestionControl, r.CongestionControl.Algorithm)
		}
		if d.Server == nil {
			t.Errorf("TCPStreams[%d].Server is nil", i)
			continue
		}
		if r.Download.CongestionControl.Source == common.CCSourceSocket && d.Server.CongestionControl != r.Download.CongestionControl.Algorithm {
			t.Errorf("TCPStreams[%d].Server.CongestionControl = %q, want %q", i, d.Server.CongestionControl, r.Download.CongestionControl.Algorithm)
		}
	}

	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"congestion_control":{`); n != 2 {
		t.Errorf("JSON has %d congestion_control objects, want 2 (upload and download)", n)
	}
}

func TestTCPBidirReportsCongestionPerSide(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var r *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() { r, err = c.RunTCPTest(shortBidirTCP()) })
	if err != nil {
		t.Fatalf("RunTCPTest: %v", err)
	}
	checkTCPCongestion(t, r)
}

func TestTLSBidirReportsCongestionPerSide(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", true)
	p := shortBidirTCP()
	p.UseTLS = true
	var r *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() { r, err = c.RunTCPTest(p) })
	if err != nil {
		t.Fatalf("RunTCPTest over TLS: %v", err)
	}
	if len(r.TCPStreams) == 0 || !r.TCPStreams[0].TLS {
		t.Fatalf("not a TLS run: %+v", r.TCPStreams)
	}
	checkTCPCongestion(t, r)
}

// The dedicated Fast Open tests (plain and TLS) take their own dial and
// result path; both legs must still be reported.
func TestFastOpenTestsReportCongestion(t *testing.T) {
	requireLoopbackTFO(t)
	for _, useTLS := range []bool{false, true} {
		name := "tcp"
		if useTLS {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) {
			_, c := startLocalServer(t, "127.0.0.1", useTLS)
			p := common.TCPTestParams{Size: common.SmallTest, PayloadSize: 4096, Parallel: 1, Duration: 1, UseFastOpen: true, UseTLS: useTLS}
			var r *common.TestResult
			var err error
			runWithTimeout(t, 30*time.Second, func() { r, err = c.RunTCPTest(p) })
			if err != nil {
				t.Fatalf("RunTCPTest: %v", err)
			}
			if !r.FastOpenAttempted {
				t.Fatalf("Fast Open path not taken: %+v", r)
			}
			checkTCPCongestion(t, r)
		})
	}
}

// QUIC: the upload leg is this client's quic-go controller, the download
// leg the server's, as its result frame named it (library, not inferred).
func TestQUICBidirReportsCongestion(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	var r *common.TestResult
	var err error
	runWithTimeout(t, 30*time.Second, func() {
		r, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1})
	})
	if err != nil {
		t.Fatalf("RunQUICTest: %v", err)
	}
	checkQUICLibraryCC(t, "QUIC upload congestion", r.CongestionControl, common.QUICGoModule, common.CCSideClient, "")
	if r.Download == nil {
		t.Fatalf("no QUIC download leg (DownloadError %q)", r.DownloadError)
	}

	checkQUICLibraryCC(t, "QUIC download congestion", r.Download.CongestionControl, common.QUICGoModule, common.CCSideServer, "")
}

// Bufferbloat load: the TCP uplink load reports this client's socket, the
// downlink load the server's (from its download-mode ack); QUIC load is
// the library's and UDP load (paced by netsplain) has none.
func TestBufferbloatLoadCongestion(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	base := common.BufferbloatTestParams{Duration: 1, BaselineProbeHz: 5, LoadBandwidth: 10, LoadPacketSize: 800, ProtoTest: "udp"}

	t.Run("tcp", func(t *testing.T) {
		p := base
		p.ProtoLoad, p.Uplink, p.Downlink = "tcp", true, true
		var r *common.TestResult
		var err error
		runWithTimeout(t, 60*time.Second, func() { r, err = c.RunBufferbloatTest(p) })
		if err != nil {
			t.Fatalf("RunBufferbloatTest: %v", err)
		}
		wantLocalTCPCongestion(t, "uplink load", r.BBCongestionUplink, common.CCSideClient)
		wantLocalTCPCongestion(t, "downlink load", r.BBCongestionDownlink, common.CCSideServer)
	})
	t.Run("quic", func(t *testing.T) {
		p := base
		p.ProtoLoad, p.Uplink = "quic", true
		var r *common.TestResult
		var err error
		runWithTimeout(t, 60*time.Second, func() { r, err = c.RunBufferbloatTest(p) })
		if err != nil {
			t.Fatalf("RunBufferbloatTest: %v", err)
		}
		checkQUICLibraryCC(t, "QUIC uplink load congestion", r.BBCongestionUplink, common.QUICGoModule, common.CCSideClient, "")
		if r.BBCongestionDownlink != nil {
			t.Fatalf("no downlink phase ran, yet %+v", r.BBCongestionDownlink)
		}
	})
	t.Run("udp", func(t *testing.T) {
		p := base
		p.ProtoLoad, p.Uplink = "udp", true
		var r *common.TestResult
		var err error
		runWithTimeout(t, 60*time.Second, func() { r, err = c.RunBufferbloatTest(p) })
		if err != nil {
			t.Fatalf("RunBufferbloatTest: %v", err)
		}
		if r.BBCongestionUplink != nil || r.BBCongestionDownlink != nil {
			t.Fatalf("UDP load reported congestion control: %+v / %+v", r.BBCongestionUplink, r.BBCongestionDownlink)
		}
	})
}
