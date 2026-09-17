package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// probeServer sends one probe request line to the server's TCP port and
// returns everything the server wrote before closing.
func probeServer(t *testing.T, s *Server, request string) []byte {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.GetTCPPort())))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(request + "\n")); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read probe reply: %v", err)
	}
	return reply
}

// A probe without want-info, which is all a pre-ServerInfo client sends,
// still gets exactly the bytes every server has always answered with.
func TestProbeLegacyReplyUnchanged(t *testing.T) {
	s := startDiagTestServer(t, false)
	got := probeServer(t, s, `{"type":"probe"}`)
	if want := "{\"status\":\"ready\"}\n"; string(got) != want {
		t.Fatalf("legacy probe reply = %q, want %q", got, want)
	}
}

// decodeProbeReply checks the reply is one JSON line and decodes it.
func decodeProbeReply(t *testing.T, raw []byte) common.ProbeReply {
	t.Helper()
	if !bytes.HasSuffix(raw, []byte("\n")) || bytes.Count(raw, []byte("\n")) != 1 {
		t.Fatalf("want-info reply is not exactly one line: %q", raw)
	}
	var reply common.ProbeReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		t.Fatalf("decode ProbeReply: %v (%q)", err, raw)
	}
	if reply.Status != "ready" || reply.ServerInfo == nil {
		t.Fatalf("reply = %+v, want status ready with server-info", reply)
	}
	return reply
}

func TestProbeWantInfoReply(t *testing.T) {
	s := startDiagTestServer(t, false)
	raw := probeServer(t, s, `{"type":"probe","want-info":true}`)
	info := decodeProbeReply(t, raw).ServerInfo
	t.Logf("ProbeReply: %s", bytes.TrimSpace(raw))

	if info.ProtocolVersion != common.ServerProtocolVersion {
		t.Errorf("ProtocolVersion = %d, want %d", info.ProtocolVersion, common.ServerProtocolVersion)
	}
	if info.OS != runtime.GOOS {
		t.Errorf("OS = %q, want %q", info.OS, runtime.GOOS)
	}
	if info.FastOpen.Platform != runtime.GOOS {
		t.Errorf("FastOpen.Platform = %q, want %q", info.FastOpen.Platform, runtime.GOOS)
	}
	if info.TLSPort != 0 {
		t.Errorf("TLSPort = %d without a TLS listener, want 0", info.TLSPort)
	}
	if info.FastOpenTLSListener {
		t.Error("FastOpenTLSListener set without a TLS listener")
	}
	if !slices.Contains(info.Capabilities, common.CapServerConn) {
		t.Errorf("Capabilities = %v, want %q", info.Capabilities, common.CapServerConn)
	}
	if info.Conn == nil {
		t.Fatal("ServerInfo.Conn is nil: the probe connection's own view is missing")
	}
	if info.Conn.Host != nil {
		t.Error("probe reply carries a host-counter delta; it is meaningless over a probe")
	}

	if runtime.GOOS != "linux" {
		return
	}
	if !info.FastOpenTCPListener {
		t.Error("FastOpenTCPListener = false on Linux")
	}
	for _, c := range []string{common.CapSavedSYN, common.CapHostCounters} {
		if !slices.Contains(info.Capabilities, c) {
			t.Errorf("Capabilities = %v, want %q on Linux", info.Capabilities, c)
		}
	}
	if info.FastOpen.Sysctl < 0 {
		t.Errorf("FastOpen.Sysctl = %d, want the kernel's value", info.FastOpen.Sysctl)
	}
	syn := info.Conn.SYN
	if syn == nil || syn.Options == nil {
		t.Fatalf("Conn.SYN = %+v, want the probe's saved SYN with options", syn)
	}
	if syn.Options.MSS <= 0 {
		t.Errorf("SYN MSS = %d, want > 0", syn.Options.MSS)
	}
	if syn.DstPort != s.GetTCPPort() {
		t.Errorf("SYN DstPort = %d, want %d", syn.DstPort, s.GetTCPPort())
	}
	if syn.Flags&0x02 == 0 {
		t.Errorf("SYN flags %#x lack SYN", syn.Flags)
	}
	if info.Conn.FastOpenAccepted == nil {
		t.Error("Conn.FastOpenAccepted is nil on Linux: the kernel verdict is known")
	}
	if info.Conn.TCP == nil {
		t.Error("Conn.TCP is nil on Linux")
	}
}

// With the TLS listener open the probe advertises its port.
func TestProbeWantInfoAdvertisesTLSPort(t *testing.T) {
	s := startDiagTestServer(t, true)

	info := decodeProbeReply(t, probeServer(t, s, `{"type":"probe","want-info":true}`)).ServerInfo
	if info.TLSPort != s.GetTLSPort() {
		t.Errorf("TLSPort = %d, want %d", info.TLSPort, s.GetTLSPort())
	}
	if runtime.GOOS == "linux" && !info.FastOpenTLSListener {
		t.Error("FastOpenTLSListener = false on Linux")
	}
}

// The start-up warning names the sysctl and the value that fixes it, and
// stays quiet when the kernel accepts TFO or the setting is unknown.
func TestFastOpenServerDisabledWarning(t *testing.T) {
	no, yes := false, true
	msg := fastOpenServerDisabledWarning(common.FastOpenHostInfo{Platform: "linux", Sysctl: 1, ServerEnabled: &no})
	for _, want := range []string{"net.ipv4.tcp_fastopen=1 lacks 0x2", "Fix: sysctl -w net.ipv4.tcp_fastopen=3"} {
		if !strings.Contains(msg, want) {
			t.Errorf("warning %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "on the server:") {
		t.Errorf("server log warning keeps the client-facing prefix: %q", msg)
	}
	if msg := fastOpenServerDisabledWarning(common.FastOpenHostInfo{Platform: "linux", Sysctl: 3, ServerEnabled: &yes}); msg != "" {
		t.Errorf("warning for an enabled kernel: %q", msg)
	}
	if msg := fastOpenServerDisabledWarning(common.FastOpenHostInfo{Platform: "darwin", Sysctl: -1}); msg != "" {
		t.Errorf("warning for an unknown setting: %q", msg)
	}
}
