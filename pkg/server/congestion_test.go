package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// moduleVersion is the version of module stamped into this test binary
// ("" when it is not linked), which is what QUICCongestion keys on.
func moduleVersion(module string) string {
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

// checkLibraryCC asserts a QUIC library value: NewReno at the linked
// version, from the library, for side.
func checkLibraryCC(t *testing.T, what string, cc *common.CongestionControl, module string, side common.CongestionSide) {
	t.Helper()
	ver := moduleVersion(module)
	if ver == "" {
		if cc == nil || cc.Source != common.CCSourceUnknown || !strings.Contains(cc.Detail, "not in build info") {
			t.Errorf("%s: %s not linked, want unknown: %+v", what, module, cc)
		}
		return
	}
	if cc == nil || cc.Algorithm != "newreno" || cc.Source != common.CCSourceLibrary || cc.Side != side ||
		!strings.Contains(cc.Detail, " "+ver) {
		t.Errorf("%s = %+v, want newreno, library, %s, detail naming %s", what, cc, side, ver)
	}
}

// The probe reply advertises the host's congestion-control configuration
// and the QUIC libraries' controllers, with the capability that says so.
func TestProbeWantInfoCongestion(t *testing.T) {
	s := startDiagTestServer(t, false)
	raw := probeServer(t, s, `{"type":"probe","want-info":true}`)
	if !bytes.Contains(raw, []byte(`"congestion":{`)) {
		t.Fatalf("probe reply lacks the congestion object: %s", raw)
	}
	info := decodeProbeReply(t, raw).ServerInfo
	if !slices.Contains(info.Capabilities, common.CapCongestion) {
		t.Errorf("Capabilities = %v, want %q", info.Capabilities, common.CapCongestion)
	}
	cg := info.Congestion
	if cg == nil {
		t.Fatal("ServerInfo.Congestion is nil")
	}
	host := common.ReadCongestionHostInfo()
	if cg.Platform != runtime.GOOS || cg.Default != host.Default || cg.Source != host.Source {
		t.Errorf("Congestion = %+v, want the host's %+v", cg, host)
	}
	checkLibraryCC(t, "Congestion.QUIC", cg.QUIC, common.QUICGoModule, common.CCSideServer)
	if v := moduleVersion(common.QUICGoModule); cg.QUIC != nil && v != "" && cg.QUIC.Detail != "quic-go "+v {
		t.Errorf("Congestion.QUIC.Detail = %q, want %q", cg.QUIC.Detail, "quic-go "+v)
	}
	checkLibraryCC(t, "Congestion.MPQUIC", cg.MPQUIC, common.MPQUICGoModule, common.CCSideServer)
	if moduleVersion(common.MPQUICGoModule) != "" && cg.MPQUIC != nil &&
		!strings.Contains(cg.MPQUIC.Detail, "one uncoupled controller per path") {
		t.Errorf("Congestion.MPQUIC.Detail = %q, want the per-path controller note", cg.MPQUIC.Detail)
	}
}

func TestCongestionHostInfoNeverNil(t *testing.T) {
	h := congestionHostInfo()
	if h == nil || h.Platform != runtime.GOOS || h.QUIC == nil || h.MPQUIC == nil {
		t.Fatalf("congestionHostInfo() = %+v", h)
	}
}

// The QUIC adapter annotates only the download leg: the server sends it.
func TestAnnotateQUICCongestion(t *testing.T) {
	var up, down common.TestResult
	annotateQUICCongestion(common.QUICGoModule, common.DirectionUpload, &up)
	annotateQUICCongestion(common.QUICGoModule, common.DirectionDownload, &down)
	annotateQUICCongestion(common.QUICGoModule, common.DirectionDownload, nil)
	if up.CongestionControl != nil {
		t.Errorf("upload leg annotated: %+v", up.CongestionControl)
	}
	checkLibraryCC(t, "download", down.CongestionControl, common.QUICGoModule, common.CCSideServer)
}

// tcpCongestionAck adds only non-empty string values.
func TestTCPCongestionAck(t *testing.T) {
	ack := map[string]string{"status": "ready"}
	tcpCongestionAck(ack, nil)
	tcpCongestionAck(ack, &common.CongestionControl{Side: common.CCSideServer})
	if len(ack) != 1 {
		t.Fatalf("empty values were added: %v", ack)
	}
	tcpCongestionAck(ack, &common.CongestionControl{Algorithm: "bbr", Side: common.CCSideServer, Source: common.CCSourceSocket})
	if ack["congestion-control"] != "bbr" || ack["congestion-control-source"] != "socket" {
		t.Fatalf("ack = %v", ack)
	}
}

// connDiag.finish reports the server socket's algorithm, which is what
// reaches the per-stream diagnostics and the probe's own view.
func TestConnDiagFinishCongestion(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acc := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); acc <- c }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sc := <-acc
	if sc == nil {
		t.Fatal("accept failed")
	}
	defer sc.Close()

	info := (&connDiag{clientAddr: c.LocalAddr().String()}).finish(sc)
	want, ok := common.TCPSocketCongestion(sc)
	if info.CongestionControl != want {
		t.Fatalf("finish CongestionControl = %q, want the socket's %q", info.CongestionControl, want)
	}
	if ok != (runtime.GOOS == "linux" || runtime.GOOS == "freebsd") {
		t.Errorf("socket read ok=%v on %s", ok, runtime.GOOS)
	}
}

// runTCPBidirLeg runs a short bidirectional TCP session against s and
// returns the upload result and the download leg's result frame.
func runTCPBidirLeg(t *testing.T, s *Server) (net.Conn, common.TestResult, *common.TestResult) {
	t.Helper()
	conn, r := dialTCPTest(t, s,
		`{"type":"tcp","size":"large","parallel":1,"duration":30,"buffer-size":0,"mode":"bidir","download-duration":1}`)
	if _, err := conn.Write(make([]byte, 64*1024)); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	up, br := decodeUploadResult(t, conn, r, 5*time.Second)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	readTCPDownloadFrames(t, br)
	down := readTCPDownloadResult(t, br)
	return conn, up, down
}

// The download leg's result frame names the server socket's algorithm;
// the upload result names none (the server only received it), though its
// per-connection view carries the socket's name.
func TestTCPBidirDownloadCarriesServerCongestion(t *testing.T) {
	s := startTestServer(t)
	_, up, down := runTCPBidirLeg(t, s)
	if up.CongestionControl != nil {
		t.Errorf("upload result carries congestion control %+v; the server is its receiver", up.CongestionControl)
	}
	cc := down.CongestionControl
	if cc == nil || cc.Side != common.CCSideServer {
		t.Fatalf("download CongestionControl = %+v, want the server's", cc)
	}
	host := common.ReadCongestionHostInfo()
	switch runtime.GOOS {
	case "linux", "freebsd":
		if cc.Source != common.CCSourceSocket || cc.Algorithm == "" {
			t.Errorf("download CongestionControl = %+v, want a socket read", cc)
		}
		if up.ServerConn == nil || up.ServerConn.CongestionControl != cc.Algorithm {
			t.Errorf("upload ServerConn = %+v, want congestion %q", up.ServerConn, cc.Algorithm)
		}
		if host.Source == common.CCSourceSystemDefault && cc.Algorithm != host.Default {
			t.Errorf("socket algorithm %q differs from the host default %q with no override", cc.Algorithm, host.Default)
		}
	default:
		if cc.Algorithm != host.Default || cc.Source != host.Source {
			t.Errorf("download CongestionControl = %+v, want the host's %+v", cc, host)
		}
	}
}

// A QUIC session's download result carries the library controller and its
// upload result none.
func TestQUICBidirCongestion(t *testing.T) {
	s := startTestServer(t)
	_, stream := dialQUICStream(t, s)
	q := quicReady(t, stream, map[string]any{
		"type": common.QUICTest, "size": common.SmallTest, "duration": 5, "proto": common.QUICProtoVersion,
		"mode": common.TCPBidirMode, "download-duration": 1,
	})
	up := quicUpload(t, q, 1000)
	if up.CongestionControl != nil {
		t.Errorf("QUIC upload result carries congestion control %+v; the server is its receiver", up.CongestionControl)
	}
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	var bytesIn, frames int64
	for {
		f := q.readHeader(t)
		if f.Flags&common.FrameFlagEnd != 0 {
			break
		}
		if _, err := q.br.Discard(int(f.Length)); err != nil {
			t.Fatal(err)
		}
		bytesIn += int64(f.Length)
		frames++
		q.writeAck(t, f)
	}
	if err := common.WriteResultFrame(stream, &common.TestResult{
		Type: common.QUICTest, Size: common.SmallTest, Direction: common.DirectionDownload,
		BytesReceived: bytesIn, PacketsReceived: frames,
	}); err != nil {
		t.Fatal(err)
	}
	down := q.readResult(t)
	checkLibraryCC(t, "QUIC download", down.CongestionControl, common.QUICGoModule, common.CCSideServer)
}

// readAckLine sends init on a fresh TCP test connection and returns the
// ready ack's raw line.
func readAckLine(t *testing.T, s *Server, init string) []byte {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(init + "\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("ack: %v", err)
	}
	return line
}

// The bufferbloat download-mode ack names the server's algorithm in two
// string keys (callers decode it as a map[string]string); every
// other test's ack stays exactly {"status":"ready"}, since that ack is on
// the path the Fast Open early-response timing measures.
func TestDownloadModeAckCongestion(t *testing.T) {
	s := startTestServer(t)
	line := readAckLine(t, s, `{"type":"tcp","size":"large","parallel":1,"duration":1,"mode":"download"}`)
	var ack map[string]string
	if err := json.Unmarshal(line, &ack); err != nil {
		t.Fatalf("download-mode ack is not a map[string]string: %v (%s)", err, line)
	}
	if ack["status"] != "ready" {
		t.Fatalf("ack = %v", ack)
	}
	host := common.ReadCongestionHostInfo()
	switch runtime.GOOS {
	case "linux", "freebsd":
		if ack["congestion-control"] == "" || ack["congestion-control-source"] != string(common.CCSourceSocket) {
			t.Errorf("ack = %v, want the socket's algorithm", ack)
		}
	default:
		if ack["congestion-control"] != host.Default || ack["congestion-control-source"] != string(host.Source) {
			t.Errorf("ack = %v, want the host's %+v", ack, host)
		}
	}

	plain := readAckLine(t, s, `{"type":"tcp","size":"large","parallel":1,"duration":1}`)
	if string(plain) != "{\"status\":\"ready\"}\n" {
		t.Errorf("upload ack = %q, want it unchanged", plain)
	}
}
