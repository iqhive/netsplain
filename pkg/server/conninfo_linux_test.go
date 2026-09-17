//go:build linux

package server

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"golang.org/x/sys/unix"
)

// requireLoopbackFastOpen skips unless this kernel both sends and accepts
// TCP Fast Open (net.ipv4.tcp_fastopen has 0x1 and 0x2).
func requireLoopbackFastOpen(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_fastopen")
	if err != nil {
		t.Skipf("cannot read tcp_fastopen sysctl: %v", err)
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || v&0x3 != 0x3 {
		t.Skipf("net.ipv4.tcp_fastopen=%q lacks 0x3", strings.TrimSpace(string(b)))
	}
}

// dialFastOpen dials with TCP_FASTOPEN_CONNECT: connect returns at once and
// the first write rides in the SYN when a cookie is cached.
func dialFastOpen(t *testing.T, port int) *net.TCPConn {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := d.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("TFO dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn.(*net.TCPConn)
}

// A TFO upload of the plain TCP test (no use-fast-open in the request, as
// the plain test path sends it) comes back with the server's view of the
// connection: the SYN as received with its TFO option and data, the kernel
// verdict, the server's TCP_INFO and the host-counter delta.
func TestServerConnInfoFastOpenUpload(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startDiagTestServer(t, false)
	port := s.GetTCPPort()

	prime := dialFastOpen(t, port)
	_ = prime.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := prime.Write([]byte(`{"type":"probe"}` + "\n")); err != nil {
		t.Fatalf("prime probe: %v", err)
	}
	_, _ = io.ReadAll(prime)

	var result common.TestResult
	for attempt := 0; ; attempt++ {
		conn := dialFastOpen(t, port)
		result = uploadOverConn(t, conn, oneWayUploadRequest, 256*1024)
		if sc := result.ServerConn; sc != nil && sc.FastOpenAccepted != nil && *sc.FastOpenAccepted {
			break
		}
		if attempt == 2 {
			t.Fatalf("no SYN data accepted in 3 TFO connections: %+v", result.ServerConn)
		}
	}
	raw, _ := json.Marshal(result.ServerConn)
	t.Logf("ServerConn: %s", raw)

	sc := result.ServerConn
	if sc.SYN == nil || sc.SYN.Options == nil {
		t.Fatalf("SYN = %+v, want the saved SYN with options", sc.SYN)
	}
	if !sc.SYN.Options.FastOpen || sc.SYN.Options.FastOpenCookieLen == 0 {
		t.Errorf("SYN options %q lack a TFO cookie", sc.SYN.Options.Summary)
	}
	if want := len(oneWayUploadRequest) + 1; sc.SYN.PayloadLen != want {
		t.Errorf("SYN PayloadLen = %d, want the %d-byte request line", sc.SYN.PayloadLen, want)
	}
	if sc.TCP == nil || sc.TCP.DataSegsIn == 0 || !sc.TCP.SYNData {
		t.Errorf("server TCP_INFO = %+v, want data segments in and SYN data", sc.TCP)
	}

	if sc.Host == nil || sc.Host.IntervalMs < 0 {
		t.Errorf("Host delta = %+v, want a host-counter delta", sc.Host)
	}
	if sc.ClientAddr == "" {
		t.Error("ClientAddr is empty")
	}
	if !result.FastOpenSuccessful {
		t.Error("FastOpenSuccessful = false although the kernel accepted the SYN data (the request did not ask for use-fast-open)")
	}
	if result.FastOpenDataSent != 0 {
		t.Errorf("FastOpenDataSent = %d for a request without use-fast-open, want 0", result.FastOpenDataSent)
	}
}

// A connection to the TLS listener gets the same server view; its SYN was
// saved by the raw listener under the TLS wrapper.
func TestServerConnInfoTLSUpload(t *testing.T) {
	s := startDiagTestServer(t, true)
	conn := dialTLS13(t, s.GetTLSPort())
	result := uploadOverConn(t, conn, oneWayUploadRequest, 64*1024)

	sc := result.ServerConn
	if sc == nil {
		t.Fatal("TLS upload result has no ServerConn")
	}
	if sc.SYN == nil || sc.SYN.DstPort != s.GetTLSPort() {
		t.Errorf("SYN = %+v, want the saved SYN to the TLS port %d", sc.SYN, s.GetTLSPort())
	}
	if sc.FastOpenAccepted == nil || *sc.FastOpenAccepted {
		t.Errorf("FastOpenAccepted = %v, want known false for a plain TLS dial", sc.FastOpenAccepted)
	}
	if sc.TCP == nil || sc.TCP.BytesReceived == 0 {
		t.Errorf("TCP = %+v, want the TLS socket's TCP_INFO", sc.TCP)
	}
	if result.FastOpenSuccessful {
		t.Error("FastOpenSuccessful = true for a connection without SYN data")
	}
}

// The download-mode result and both legs of a bidirectional test carry it
// too.
func TestServerConnInfoDownloadAndBidir(t *testing.T) {
	s := startDiagTestServer(t, false)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.GetTCPPort()))

	t.Run("download mode", func(t *testing.T) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write([]byte(`{"type":"tcp","size":"small","parallel":1,"duration":1,"buffer-size":0,"mode":"download"}` + "\n")); err != nil {
			t.Fatal(err)
		}

		all, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		i := strings.LastIndex(string(all), `{"type":"tcp"`)
		if i < 0 {
			t.Fatal("no result after the download payload")
		}
		line := strings.TrimSpace(string(all[i:]))
		var result common.TestResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			t.Fatalf("download result %q: %v", line, err)
		}
		if result.ServerConn == nil || result.ServerConn.TCP == nil || result.ServerConn.TCP.BytesSent == 0 {
			t.Errorf("download-mode ServerConn = %+v, want the sender's TCP_INFO", result.ServerConn)
		}
	})

	t.Run("bidir", func(t *testing.T) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := conn.Write([]byte(`{"type":"tcp","size":"large","parallel":1,"duration":30,"buffer-size":0,"mode":"bidir","download-duration":1}` + "\n")); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(conn)
		if _, err := r.ReadBytes('\n'); err != nil {
			t.Fatalf("ack: %v", err)
		}
		if _, err := conn.Write(make([]byte, 100_000)); err != nil {
			t.Fatal(err)
		}
		_ = conn.(*net.TCPConn).CloseWrite()

		dec := json.NewDecoder(r)
		var up common.TestResult
		if err := dec.Decode(&up); err != nil {
			t.Fatalf("upload result: %v", err)
		}
		if up.ServerConn == nil || up.ServerConn.TCP == nil {
			t.Errorf("upload leg ServerConn = %+v", up.ServerConn)
		}
		br := bufio.NewReader(io.MultiReader(dec.Buffered(), r))
		if err := common.SkipJSONLineTail(br); err != nil {
			t.Fatalf("skip result tail: %v", err)
		}
		hdr := make([]byte, common.FrameHeaderLen)
		for {
			f, err := common.ReadFrameHeader(br, hdr)
			if err != nil {
				t.Fatalf("frame: %v", err)
			}
			if f.IsResult {
				down, err := common.ReadResultFrameBody(br, f.ResultLen)
				if err != nil {
					t.Fatalf("result frame: %v", err)
				}
				if down.ServerConn == nil || down.ServerConn.TCP == nil || down.ServerConn.TCP.BytesSent == 0 {
					t.Errorf("download leg ServerConn = %+v, want the sender's TCP_INFO", down.ServerConn)
				}
				return
			}
			if _, err := io.CopyN(io.Discard, br, int64(f.Length)); err != nil {
				t.Fatalf("payload: %v", err)
			}
		}
	})
}

// The TLS-over-TFO path (tls_fastopen) dials the TLS port with
// TCP_FASTOPEN_CONNECT, so the ClientHello rides in the SYN; the server
// must see it as accepted SYN data too.
func TestServerConnInfoTLSFastOpen(t *testing.T) {
	requireLoopbackFastOpen(t)
	s := startDiagTestServer(t, true)
	port := s.GetTLSPort()

	var result common.TestResult
	for attempt := 0; ; attempt++ {
		raw := dialFastOpen(t, port)
		conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) //nolint:gosec // test server
		t.Cleanup(func() { _ = conn.Close() })
		result = uploadOverConn(t, conn, oneWayUploadRequest, 64*1024)
		if sc := result.ServerConn; sc != nil && sc.FastOpenAccepted != nil && *sc.FastOpenAccepted {
			break
		}
		if attempt == 2 {
			t.Fatalf("no TLS SYN data accepted in 3 TFO connections: %+v", result.ServerConn)
		}
	}
	sc := result.ServerConn
	if sc.SYN == nil || sc.SYN.PayloadLen <= 0 {
		t.Errorf("SYN = %+v, want the ClientHello as SYN payload", sc.SYN)
	}
	if !result.FastOpenSuccessful {
		t.Error("FastOpenSuccessful = false although the kernel accepted the TLS SYN data")
	}
}
