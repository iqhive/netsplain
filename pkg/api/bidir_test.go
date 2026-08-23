package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// startLiveServer starts a measurement server on loopback ephemeral ports
// and stops it when the test ends. With useTLS the TLS listener (needed by
// the tls_fastopen leg of a full run) is started with a generated
// certificate; a host that cannot do that skips the test rather than
// failing it.
func startLiveServer(t *testing.T, useTLS bool) *server.Server {
	t.Helper()
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, useTLS, "", "")
	if err := s.Start(); err != nil {
		if useTLS {
			t.Skipf("cannot start TLS server: %v", err)
		}
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s
}

func newLiveHandler(t *testing.T) http.Handler {
	t.Helper()
	authManager, err := auth.NewAuthManager("test_key", "", 1000, "")
	if err != nil {
		t.Fatalf("NewAuthManager: %v", err)
	}
	return NewAPI(authManager).HTTPHandler()
}

// postTestRequest posts body to a test endpoint and returns the raw
// top-level JSON keys (to assert on presence, which omitempty makes
// meaningful) alongside the decoded body. The handler runs a real
// measurement, so it is bounded rather than trusted to return.
func postTestRequest(t *testing.T, h http.Handler, path, body string) (map[string]json.RawMessage, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, req)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatalf("%s did not answer within 60s", path)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", path, w.Code, w.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("%s: decode body: %v\n%s", path, err, w.Body.String())
	}
	return raw, w.Body.Bytes()
}

// The throughput endpoints measure both directions unless one_way is set:
// the response is still one TestResult, whose top-level fields are the
// upload leg and whose "download" object is the server-to-client leg.
func TestTestEndpointsBidirectionalByDefault(t *testing.T) {
	s := startLiveServer(t, false)
	h := newLiveHandler(t)

	cases := []struct {
		name, path, body string
		testType         common.TestType
	}{
		{"tcp", "/api/test/tcp", fmt.Sprintf(`{"server_addr":"127.0.0.1","server_tcp_port":%d,"size":"small","parallel":1,"duration":1`, s.GetTCPPort()), common.TCPTest},
		{"udp", "/api/test/udp", fmt.Sprintf(`{"server_addr":"127.0.0.1","server_udp_port":%d,"size":"small","duration":1,"bandwidth":10`, s.GetUDPPort()), common.UDPTest},
		{"quic", "/api/test/quic", fmt.Sprintf(`{"server_addr":"127.0.0.1","server_quic_port":%d,"size":"small","duration":1`, s.GetQUICPort()), common.QUICTest},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/default", func(t *testing.T) {
			raw, body := postTestRequest(t, h, tc.path, tc.body+`}`)
			if _, ok := raw["download"]; !ok {
				t.Fatalf("default run has no download object (download_error=%s): %s", raw["download_error"], body)
			}
			if _, ok := raw["download_error"]; ok {
				t.Fatalf("a measured download must not also report download_error: %s", body)
			}
			var result common.TestResult
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatalf("decode TestResult: %v", err)
			}
			if result.Type != tc.testType || result.Direction != common.DirectionUpload {
				t.Fatalf("top level = %s/%q, want %s/upload", result.Type, result.Direction, tc.testType)
			}
			d := result.Download
			if d.Direction != common.DirectionDownload || d.Type != tc.testType || d.Size != result.Size {
				t.Fatalf("download leg labelled %s/%q/%s, want %s/download/%s", d.Type, d.Direction, d.Size, tc.testType, result.Size)
			}
			if d.BytesReceived <= 0 || d.MeanThroughput <= 0 || d.Duration <= 0 {
				t.Fatalf("download leg carries no measurement: %+v", d)
			}
			if d.Download != nil || d.DownloadError != "" {
				t.Fatalf("the nested leg must not nest further: %+v", d)
			}
			if result.BytesSent <= 0 || result.MeanThroughput <= 0 {
				t.Fatalf("upload leg lost its figures: %+v", result)
			}
		})
		t.Run(tc.name+"/one_way", func(t *testing.T) {
			raw, body := postTestRequest(t, h, tc.path, tc.body+`,"one_way":true}`)
			if _, ok := raw["download"]; ok {
				t.Fatalf("one_way run must not carry a download object: %s", body)
			}
			if _, ok := raw["download_error"]; ok {
				t.Fatalf("one_way run must not report a download error: %s", body)
			}
			var result common.TestResult
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatalf("decode TestResult: %v", err)
			}
			if result.BytesSent <= 0 {
				t.Fatalf("one_way run lost its upload figures: %+v", result)
			}
		})
	}
}

// Every TCP-family entry of a full run is one result per (type, size) with
// its download leg nested, and the Fast Open relabelling reaches the nested
// leg too (a "tcp_fastopen" entry must not carry a "tcp" download).
func TestFullTestEntriesCarryDownload(t *testing.T) {
	s := startLiveServer(t, true)
	h := newLiveHandler(t)

	body := fmt.Sprintf(`{"server_addr":"127.0.0.1","server_tcp_port":%d,"server_tls_port":%d,"run_tcp":true,"run_udp":false,"run_mtu":false,"parallel":1,"duration":1}`,
		s.GetTCPPort(), s.GetTLSPort())
	_, out := postTestRequest(t, h, "/api/test/full", body)

	var summary common.TestSummary
	if err := json.Unmarshal(out, &summary); err != nil {
		t.Fatalf("decode TestSummary: %v\n%s", err, out)
	}
	if len(summary.Results) == 0 {
		t.Fatal("full run produced no results")
	}
	seen := map[string]bool{}
	for _, r := range summary.Results {
		key := string(r.Type) + "/" + string(r.Size)
		if seen[key] {
			t.Fatalf("more than one entry for %s: a bidirectional test is one entry", key)
		}
		seen[key] = true
		if r.Direction != common.DirectionUpload {
			t.Errorf("%s: top-level direction %q, want upload", key, r.Direction)
		}
		if r.Download == nil {
			t.Errorf("%s: no download leg (download_error=%q)", key, r.DownloadError)
			continue
		}
		if r.Download.Type != r.Type || r.Download.Direction != common.DirectionDownload {
			t.Errorf("%s: download leg labelled %s/%q", key, r.Download.Type, r.Download.Direction)
		}
		if r.Download.BytesReceived <= 0 {
			t.Errorf("%s: download leg has no bytes: %+v", key, r.Download)
		}
	}
	for _, size := range []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest} {
		if !seen["tcp/"+string(size)] {
			t.Errorf("plain tcp %s entry missing; got %v", size, seen)
		}
	}
	t.Logf("full run entries: %v", seen)
}
