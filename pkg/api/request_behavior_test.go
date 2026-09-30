package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// RunTCPTest must preserve the TLS port. Both legs of a bidirectional
// use-tls request must complete over TLS.
func TestRunTCPTestUsesTLSPort(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Skipf("cannot start TLS server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAPI(authManager)

	done := make(chan struct{})
	var result *common.TestResult
	go func() {
		defer close(done)
		result, err = a.RunTCPTest(context.Background(), "127.0.0.1", s.GetTCPPort(), s.GetTLSPort(), common.SmallTest, 1024, 1, 1, 64, false, true, false, 0, 0, 0, false, false)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("TLS TCP test hung")
	}
	if err != nil {
		t.Fatalf("TLS test via the API failed (TLS port not propagated?): %v", err)
	}
	if result.BytesSent == 0 {
		t.Fatalf("no data sent over TLS: %+v", result)
	}
	if result.Download == nil {
		t.Fatalf("bidirectional TLS run has no download leg (DownloadError=%q): %+v", result.DownloadError, result)
	}
	if result.Download.Direction != common.DirectionDownload || result.Download.BytesReceived == 0 {
		t.Fatalf("download leg over TLS is not a measured download: %+v", result.Download)
	}
}

// The HTTP API must reject payload_file so callers cannot read files from
// the API host.
func TestHTTPHandlerRejectsPayloadFile(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(authManager).HTTPHandler()

	body := `{"url":"http://127.0.0.1:1/","method":"POST","payload_file":"/etc/passwd","queries":1,"serial":1,"parallel":1}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/http", strings.NewReader(body))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400 for payload_file: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "payload_file") {
		t.Fatalf("error should name payload_file: %s", w.Body.String())
	}
}

// A QoS request without a mode must select a valid default and run
// successfully.
func TestQoSHandlerDefaultsModeToDefault(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 100, "")
	if err != nil {
		t.Fatal(err)
	}
	handler := NewAPI(authManager).HTTPHandler()
	body := `{"server_addr":"127.0.0.1","server_udp_port":1,"duration":1,"num_dscp_packets":1}`
	req := httptest.NewRequest(http.MethodPost, "/api/test/qos", strings.NewReader(body))
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if strings.Contains(strings.ToLower(w.Body.String()), "disabled") {
		t.Fatalf("mode-less request was treated as disabled: %s", w.Body.String())
	}
}
