package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/trend"
)

// closedTCPPort returns a loopback port nothing listens on.
func closedTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

// An invalid investigate value is rejected before any test runs.
func TestFullTestRejectsInvalidInvestigate(t *testing.T) {
	h := newTestAPI(t, 1000).HTTPHandler()
	w := postJSON(t, h, "/api/test/full", `{"server_addr":"127.0.0.1","run_tcp":true,"investigate":"sometimes"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "investigate") {
		t.Errorf("error does not name the parameter: %s", w.Body.String())
	}
}

func TestInvestigateEndpointValidation(t *testing.T) {
	h := newTestAPI(t, 1000).HTTPHandler()
	for name, body := range map[string]string{
		"missing server":   `{"server_tcp_port":5201}`,
		"missing tcp port": `{"server_addr":"127.0.0.1"}`,
		"invalid mode":     `{"server_addr":"127.0.0.1","server_tcp_port":1,"mode":"sometimes"}`,
		"mode off":         `{"server_addr":"127.0.0.1","server_tcp_port":1,"mode":"off"}`,
		"unknown mode":     `{"server_addr":"127.0.0.1","server_tcp_port":1,"modes":["tfo-path","nope"]}`,
		"budget too large": `{"server_addr":"127.0.0.1","server_tcp_port":1,"budget_seconds":601}`,
		"negative budget":  `{"server_addr":"127.0.0.1","server_tcp_port":1,"budget_seconds":-1}`,
	} {
		t.Run(name, func(t *testing.T) {
			if w := postJSON(t, h, "/api/investigate", body); w.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400: %s", w.Code, w.Body.String())
			}
		})
	}
	req := httptest.NewRequest(http.MethodGet, "/api/investigate", nil)
	req.Header.Set("X-API-Key", "test_key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET status %d, want 405", w.Code)
	}
}

// A valid request answers 200 with both lists, whatever the engine found:
// here against a port nothing listens on, so nothing is sent beyond the
// refused probe connections.
func TestInvestigateEndpointResponseShape(t *testing.T) {
	h := newTestAPI(t, 1000).HTTPHandler()
	port := strconv.Itoa(closedTCPPort(t))
	w := postJSON(t, h, "/api/investigate",
		`{"server_addr":"127.0.0.1","server_tcp_port":`+port+`,"modes":["tfo-path"],"budget_seconds":5}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response: %v", err)
	}
	var problems []common.DetectedProblem
	if err := json.Unmarshal(resp["problems"], &problems); err != nil || resp["problems"] == nil || string(resp["problems"]) == "null" {
		t.Errorf("problems = %s (%v), want a list", resp["problems"], err)
	}
	var investigations []common.TestResult
	if err := json.Unmarshal(resp["investigations"], &investigations); err != nil || string(resp["investigations"]) == "null" {
		t.Fatalf("investigations = %s (%v), want a list", resp["investigations"], err)
	}

	if len(investigations) != 1 || investigations[0].Investigation == nil ||
		investigations[0].Investigation.Mode != common.InvestigationModeTFOPath {
		t.Errorf("investigations = %s, want one tfo-path result", resp["investigations"])
	}
}

// The test slot is shared with the test endpoints.
func TestInvestigateEndpointHonoursTestSlot(t *testing.T) {
	a := newTestAPI(t, 1000)
	h := a.HTTPHandler()
	release, ok := a.tryAcquireTestSlot()
	if !ok {
		t.Fatal("slot busy")
	}
	defer release()
	w := postJSON(t, h, "/api/investigate", `{"server_addr":"127.0.0.1","server_tcp_port":1}`)
	if w.Code != http.StatusConflict {
		t.Errorf("status %d, want 409 while another test runs", w.Code)
	}
}

// Scheduled jobs retain no_fast_open and investigate across restarts.
// Missing optional fields load with defaults; create validates both fields.
func TestScheduleFastOpenAndInvestigatePersist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jobs.json")

	legacy := `[{"id":"legacy","test_type":"tcp","server_addr":"127.0.0.1","server_tcp_port":1,"duration":1,"interval_seconds":3600,"max_runs":0,"one_way":true},` +
		`{"id":"handedited","test_type":"tcp","server_addr":"127.0.0.1","server_tcp_port":1,"duration":1,"interval_seconds":3600,"investigate":"none"}]`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := trend.NewCSVStore(filepath.Join(dir, "trends.csv"))
	if err != nil {
		t.Fatal(err)
	}

	a := newTestAPI(t, 1000)
	h := a.HTTPHandler()

	release, _ := a.tryAcquireTestSlot()
	defer release()
	if err := a.SetTrendStore(store, path); err != nil {
		t.Fatal(err)
	}
	defer a.deleteScheduledJob("legacy")
	defer a.deleteScheduledJob("handedited")
	jobs := a.listScheduledJobs()
	if len(jobs) != 2 {
		t.Fatalf("loaded %d jobs, want 2: %+v", len(jobs), jobs)
	}
	for _, j := range jobs {
		if j.NoFastOpen || j.Investigate != common.InvestigateOff {
			t.Errorf("job %s loaded as no_fast_open=%v investigate=%q, want TFO on and investigations off", j.ID, j.NoFastOpen, j.Investigate)
		}
	}

	w := postJSON(t, h, "/api/schedule/create",
		`{"test_type":"tcp","server_addr":"127.0.0.1","server_tcp_port":1,"duration":1,"interval_seconds":3600,"no-fast-open":true,"investigate":"true"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create: status %d: %s", w.Code, w.Body.String())
	}
	var created scheduledJobSummary
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	defer a.deleteScheduledJob(created.ID)
	if !created.NoFastOpen || created.Investigate != common.InvestigateAll {
		t.Fatalf("created job = %+v, want no_fast_open and investigate all", created.scheduledJobConfig)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved []map[string]interface{}
	if err := json.Unmarshal(body, &saved); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, s := range saved {
		if s["id"] != created.ID {
			continue
		}
		found = true
		if s["no_fast_open"] != true || s["investigate"] != "all" {
			t.Errorf("persisted job = %v, want no_fast_open true and investigate all", s)
		}
	}
	if !found {
		t.Fatalf("new job not persisted: %s", body)
	}

	b := NewAPI(nil)
	releaseB, _ := b.tryAcquireTestSlot()
	defer releaseB()
	if err := b.SetTrendStore(store, path); err != nil {
		t.Fatal(err)
	}
	for _, j := range b.listScheduledJobs() {
		defer b.deleteScheduledJob(j.ID)
		switch j.ID {
		case created.ID:
			if !j.NoFastOpen || j.Investigate != common.InvestigateAll {
				t.Errorf("reloaded job lost its settings: %+v", j.scheduledJobConfig)
			}
		case "legacy", "handedited":
			if j.NoFastOpen || j.Investigate != common.InvestigateOff {
				t.Errorf("reloaded legacy job changed: %+v", j.scheduledJobConfig)
			}
		}
	}
}

func TestScheduleCreateValidatesInvestigate(t *testing.T) {
	dir := t.TempDir()
	store, err := trend.NewCSVStore(filepath.Join(dir, "trends.csv"))
	if err != nil {
		t.Fatal(err)
	}
	a := newTestAPI(t, 1000)
	h := a.HTTPHandler()
	release, _ := a.tryAcquireTestSlot()
	defer release()
	if err := a.SetTrendStore(store, filepath.Join(dir, "jobs.json")); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"unknown value": `{"test_type":"tcp","server_addr":"127.0.0.1","interval_seconds":3600,"investigate":"sometimes"}`,
		"udp job":       `{"test_type":"udp","server_addr":"127.0.0.1","interval_seconds":3600,"investigate":"auto"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if w := postJSON(t, h, "/api/schedule/create", body); w.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400: %s", w.Code, w.Body.String())
			}
		})
	}

	w := postJSON(t, h, "/api/schedule/create", `{"test_type":"tcp","server_addr":"127.0.0.1","server_tcp_port":1,"interval_seconds":3600,"investigate":"off","no_fast_open":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var summary scheduledJobSummary
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	defer a.deleteScheduledJob(summary.ID)
	if summary.Investigate != common.InvestigateOff || !summary.NoFastOpen {
		t.Errorf("created job = %+v, want investigate off (canonical) and no_fast_open", summary.scheduledJobConfig)
	}
	if strings.Contains(w.Body.String(), `"investigate"`) {
		t.Errorf("investigate off should be omitted like a legacy job: %s", w.Body.String())
	}
}

// Investigations run once per tested address, each with its own results;
// a result without an address (MTU discovery) goes to every address, and
// only becomes a group of its own when nothing else names one.
func TestResultsByAddress(t *testing.T) {
	results := []common.TestResult{
		{Type: common.MTUTest},
		{Type: common.TCPTest, Address: "192.0.2.1"},
		{Type: common.TCPTest, Address: "2001:db8::1"},
		{Type: common.TCPFastOpenTest, Address: "192.0.2.1"},
	}
	groups := resultsByAddress("example.net", results)
	if len(groups) != 2 || groups[0].address != "192.0.2.1" || groups[1].address != "2001:db8::1" {
		t.Fatalf("groups = %+v, want 192.0.2.1 then 2001:db8::1", groups)
	}
	if n := len(groups[0].results); n != 3 {
		t.Errorf("192.0.2.1 has %d results, want its 2 plus the shared MTU result", n)
	}
	if n := len(groups[1].results); n != 2 {
		t.Errorf("2001:db8::1 has %d results, want its 1 plus the shared MTU result", n)
	}

	only := resultsByAddress("example.net", []common.TestResult{{Type: common.MTUTest}})
	if len(only) != 1 || only[0].address != "example.net" || len(only[0].results) != 1 {
		t.Errorf("address-less results = %+v, want one group for the requested address", only)
	}
}
