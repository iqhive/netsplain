package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

type cfgUseTFOTrue struct{}

func (c cfgUseTFOTrue) UseTCPFastOpen() bool      { return true }
func (c cfgUseTFOTrue) MonitoringInterval() int   { return 1 }
func (c cfgUseTFOTrue) Mode() string              { return "auto" }
func (c cfgUseTFOTrue) AutoShortTermSeconds() int { return 1 }
func (c cfgUseTFOTrue) AutoLongTermSeconds() int  { return 1 }

type cfgUseTFOFalse2 struct{}

func (c cfgUseTFOFalse2) UseTCPFastOpen() bool      { return false }
func (c cfgUseTFOFalse2) MonitoringInterval() int   { return 1 }
func (c cfgUseTFOFalse2) Mode() string              { return "auto" }
func (c cfgUseTFOFalse2) AutoShortTermSeconds() int { return 1 }
func (c cfgUseTFOFalse2) AutoLongTermSeconds() int  { return 1 }

func captureStdout(fn func()) string {
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	fn()

	_ = w.Close()
	os.Stdout = old
	<-done
	return buf.String()
}

func makeTestReq(addr string, port int, cfg interface{}) *common.TestRequest {
	tr := common.ConfigToTestRequest(addr, port, 0, 0, 0, 53, "8.8.8.8", false, false, false, false, true, cfg)
	tr.TestTypes = []common.TestType{common.TCPTest}
	tr.PayloadSize = 128
	tr.Duration = 0
	tr.Parallel = 1
	tr.Size = common.SmallTest
	tr.MinAutoRunSeconds = 0
	tr.MaxTimeToPlateauSeconds = 0
	tr.RunAfterPlateauSeconds = 0
	return tr
}

func TestStartupTFO_DisabledByConfig(t *testing.T) {
	tr := makeTestReq("127.0.0.1", 59991, cfgUseTFOFalse2{})
	cl := NewClient(tr.ServerAddr, tr.ServerTCPPort, tr.ServerTLSPort, tr.ServerUDPPort, tr.ServerQUICPort, tr.DNSServerPort, tr.DNSServerIP, false, false, false, false, true, cfgUseTFOFalse2{})

	out := captureStdout(func() {
		_, _ = cl.RunTestsWithRequest(tr)
	})

	want := "Startup: TCP Fast Open disabled by configuration"
	if !isTCPFastOpenSupported() {
		want = "Startup: TCP Fast Open unsupported on this platform"
	}
	if !strings.Contains(out, want) {
		t.Fatalf("expected %q, got: %q", want, out)
	}
}

func TestStartupTFO_NotAvailableConnectionRefused(t *testing.T) {
	tr := makeTestReq("127.0.0.1", 59992, cfgUseTFOTrue{})
	cl := NewClient(tr.ServerAddr, tr.ServerTCPPort, tr.ServerTLSPort, tr.ServerUDPPort, tr.ServerQUICPort, tr.DNSServerPort, tr.DNSServerIP, false, false, false, false, true, cfgUseTFOTrue{})

	out := captureStdout(func() {
		_, _ = cl.RunTestsWithRequest(tr)
	})

	if !(strings.Contains(out, "Startup: TCP Fast Open not available for this server") ||
		strings.Contains(out, "Startup: TCP Fast Open unsupported on this platform")) {
		t.Fatalf("expected not-available or unsupported message, got: %q", out)
	}
}

func TestStartupTFO_SupportedMessageWhenLocalServer(t *testing.T) {
	lnRaw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("unable to start local listener")
		return
	}
	defer lnRaw.Close()
	tln, ok := lnRaw.(*net.TCPListener)
	if !ok {
		t.Skip("not a TCP listener")
		return
	}
	addr := tln.Addr().(*net.TCPAddr)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tln.SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := tln.Accept()
		if err == nil && conn != nil {
			_ = conn.SetDeadline(time.Now().Add(1 * time.Second))
			_, _ = io.Copy(io.Discard, conn)
			conn.Close()
		}
	}()

	tr := makeTestReq("127.0.0.1", addr.Port, cfgUseTFOTrue{})
	cl := NewClient(tr.ServerAddr, tr.ServerTCPPort, tr.ServerTLSPort, tr.ServerUDPPort, tr.ServerQUICPort, tr.DNSServerPort, tr.DNSServerIP, false, false, false, false, true, cfgUseTFOTrue{})

	out := captureStdout(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		tfoAvailable := cl.detectAndCacheTFO(ctx, tr)

		configDisabled := false
		if cfg, ok := cl.config.(interface{ UseTCPFastOpen() bool }); ok {
			if !cfg.UseTCPFastOpen() {
				configDisabled = true
			}
		}
		platformUnsupported := !isTCPFastOpenSupported()

		switch {
		case platformUnsupported:
			fmt.Println("Startup: TCP Fast Open unsupported on this platform")
		case configDisabled:
			fmt.Println("Startup: TCP Fast Open disabled by configuration (--use-tcp-fast-open=false)")
		case tfoAvailable:
			fmt.Println("Startup: TCP Fast Open available; will be used for TCP connections")
		default:
			fmt.Println("Startup: TCP Fast Open not available for this server; will not be used")
		}
	})
	<-done

	if !(strings.Contains(out, "Startup: TCP Fast Open not available for this server") ||
		strings.Contains(out, "Startup: TCP Fast Open unsupported on this platform")) {
		t.Fatalf("expected not-available or unsupported message for a non-TFO listener, got: %q", out)
	}
}

// Against a real netsplain server (Fast Open enabled on its listener) the
// startup message must agree with the detection verdict, whichever way the
// kernel decides.
func TestStartupTFO_MessageMatchesDetectionAgainstRealServer(t *testing.T) {
	srv := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := srv.Start(); err != nil {
		t.Skipf("cannot start server: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	tr := makeTestReq("127.0.0.1", srv.GetTCPPort(), cfgUseTFOTrue{})
	cl := NewClient(tr.ServerAddr, tr.ServerTCPPort, tr.ServerTLSPort, tr.ServerUDPPort, tr.ServerQUICPort, tr.DNSServerPort, tr.DNSServerIP, false, false, false, false, true, cfgUseTFOTrue{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	available := cl.detectAndCacheTFO(ctx, tr)

	out := captureStdout(func() { _, _ = cl.RunTestsWithRequest(tr) })
	if !isTCPFastOpenSupported() {
		if available || !strings.Contains(out, "Startup: TCP Fast Open unsupported on this platform") {
			t.Fatalf("unsupported platform: detection %v, startup printed %q", available, out)
		}
		return
	}
	if available && !strings.Contains(out, "Startup: TCP Fast Open available") {
		t.Fatalf("detection says available but startup printed: %q", out)
	}
	if !available && !strings.Contains(out, "Startup: TCP Fast Open not available") {
		t.Fatalf("detection says unavailable but startup printed: %q", out)
	}
}
func TestPreflight_DoesNotMutateRequest(t *testing.T) {
	tr := makeTestReq("127.0.0.1", 59993, cfgUseTFOTrue{})
	tr.UseFastOpen = true
	cl := NewClient(tr.ServerAddr, tr.ServerTCPPort, tr.ServerTLSPort, tr.ServerUDPPort, tr.ServerQUICPort, tr.DNSServerPort, tr.DNSServerIP, false, false, false, false, true, cfgUseTFOTrue{})

	_ = captureStdout(func() {
		_, _ = cl.RunTestsWithRequest(tr)
	})

	if !tr.UseFastOpen {
		t.Fatalf("preflight mutated original TestRequest.UseFastOpen; expected true, got false")
	}
}

func TestStartup_NoTFOMessageWhenNoTCP(t *testing.T) {
	tr := common.ConfigToTestRequest("127.0.0.1", 59994, 0, 0, 0, 53, "8.8.8.8", false, false, false, false, true, cfgUseTFOTrue{})
	tr.TestTypes = []common.TestType{common.UDPTest}
	cl := NewClient(tr.ServerAddr, tr.ServerTCPPort, tr.ServerTLSPort, tr.ServerUDPPort, tr.ServerQUICPort, tr.DNSServerPort, tr.DNSServerIP, false, false, false, false, true, cfgUseTFOTrue{})

	out := captureStdout(func() {
		_, _ = cl.RunTestsWithRequest(tr)
	})

	if strings.Contains(out, "Startup: TCP Fast Open") {
		t.Fatalf("unexpected TFO startup message for non-TCP tests: %q", out)
	}
}
