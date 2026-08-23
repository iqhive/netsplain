package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
	"github.com/iqhive/netsplain/pkg/trend"
)

func newScheduleTestAPI(t *testing.T) (*API, string) {
	t.Helper()
	authManager, err := auth.NewAuthManager("test_key", "", 1000, "")
	if err != nil {
		t.Fatalf("NewAuthManager: %v", err)
	}
	a := NewAPI(authManager)

	storePath := filepath.Join(t.TempDir(), "trends.csv")
	store, err := trend.NewCSVStore(storePath)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}
	if err := a.SetTrendStore(store, storePath+".jobs.json"); err != nil {
		t.Fatalf("SetTrendStore: %v", err)
	}
	return a, storePath
}

func doScheduleRequest(t *testing.T, a *API, method, path string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	switch {
	case body != nil:
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)

	default:
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("X-API-Key", "test_key")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.HTTPHandler().ServeHTTP(w, req)
	return w
}

func TestScheduleCreateDisabledWithoutStore(t *testing.T) {
	authManager, err := auth.NewAuthManager("test_key", "", 1000, "")
	if err != nil {
		t.Fatalf("NewAuthManager: %v", err)
	}
	a := NewAPI(authManager)

	w := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/create", map[string]interface{}{
		"test_type":        "tcp",
		"server_addr":      "127.0.0.1",
		"interval_seconds": 1,
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("got status %d, want 400 when no trend store is configured; body: %s", w.Code, w.Body.String())
	}
}

func TestScheduleRequiresAuth(t *testing.T) {
	a, _ := newScheduleTestAPI(t)
	req := httptest.NewRequest(http.MethodGet, "/api/schedule/list", nil)
	w := httptest.NewRecorder()
	a.HTTPHandler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("got status %d, want 401 without an API key", w.Code)
	}
}

func TestScheduleCreateRejectsInvalidConfig(t *testing.T) {
	a, _ := newScheduleTestAPI(t)
	cases := []map[string]interface{}{
		{"test_type": "quic", "server_addr": "127.0.0.1", "interval_seconds": 1},
		{"test_type": "tcp", "server_addr": "", "interval_seconds": 1},
		{"test_type": "tcp", "server_addr": "127.0.0.1", "interval_seconds": 0},
		{"test_type": "tcp", "server_addr": "127.0.0.1", "interval_seconds": -5},
		{"test_type": "tcp", "server_addr": "127.0.0.1", "interval_seconds": 1, "max_runs": -1},
	}
	for _, body := range cases {
		w := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/create", body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("config %+v: got status %d, want 400; body: %s", body, w.Code, w.Body.String())
		}
	}
}

// TestScheduleRunsAndRecordsTrend is the end-to-end path: a job created
// against a real local server actually runs (immediately, not only after
// its first interval elapses), appears in the listing with a run recorded,
// and its result is queryable from the trend store.
func TestScheduleRunsAndRecordsTrend(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	a, storePath := newScheduleTestAPI(t)

	createResp := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/create", map[string]interface{}{
		"test_type":        "tcp",
		"server_addr":      "127.0.0.1",
		"server_tcp_port":  s.GetTCPPort(),
		"size":             common.SmallTest,
		"payload_size":     1024,
		"parallel":         1,
		"duration":         1,
		"buffer_size":      64,
		"interval_seconds": 3600,
	})
	if createResp.Code != http.StatusOK {
		t.Fatalf("create: got status %d, body: %s", createResp.Code, createResp.Body.String())
	}
	var created scheduledJobSummary
	if err := json.Unmarshal(createResp.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.ID == "" {
		t.Fatal("create response did not include a job id")
	}

	t.Cleanup(func() { a.deleteScheduledJob(created.ID) })

	waitForCondition(t, 10*time.Second, func() bool {
		listResp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/list", nil)
		var body struct {
			Jobs []scheduledJobSummary `json:"jobs"`
		}
		if err := json.Unmarshal(listResp.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode list response: %v", err)
		}
		for _, job := range body.Jobs {
			if job.ID == created.ID {
				return job.RunCount >= 1
			}
		}
		return false
	}, "job never recorded a run")

	resultsResp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/results?id="+created.ID, nil)
	if resultsResp.Code != http.StatusOK {
		t.Fatalf("results: got status %d, body: %s", resultsResp.Code, resultsResp.Body.String())
	}
	var results struct {
		Records []trend.Record `json:"records"`
	}
	if err := json.Unmarshal(resultsResp.Body.Bytes(), &results); err != nil {
		t.Fatalf("decode results response: %v", err)
	}
	if len(results.Records) == 0 {
		t.Fatal("expected at least one trend record")
	}
	if !results.Records[0].Success {
		t.Fatalf("expected the run against a live server to succeed, got: %+v", results.Records[0])
	}

	if rec := results.Records[0]; !rec.HasDownload || rec.DownMeanThroughput <= 0 || rec.MeanThroughput <= 0 {
		t.Fatalf("bidirectional scheduled run must record both legs, got: %+v", rec)
	}

	raw, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read trend store: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 {
		t.Fatalf("trend store has no data row:\n%s", raw)
	}
	header := strings.Split(lines[0], ",")
	if !strings.Contains(lines[0], "has_download") || !strings.Contains(lines[0], "down_mean_throughput_mbps") {
		t.Fatalf("trend header lacks the download columns: %s", lines[0])
	}
	if n := len(strings.Split(lines[1], ",")); n != len(header) {
		t.Fatalf("trend row has %d fields, header has %d: %s", n, len(header), lines[1])
	}

	deleteResp := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/delete", map[string]string{"id": created.ID})
	if deleteResp.Code != http.StatusOK {
		t.Fatalf("delete: got status %d, body: %s", deleteResp.Code, deleteResp.Body.String())
	}

	deleteAgainResp := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/delete", map[string]string{"id": created.ID})
	if deleteAgainResp.Code != http.StatusNotFound {
		t.Fatalf("deleting an already-deleted job: got status %d, want 404", deleteAgainResp.Code)
	}
}

// TestScheduleJobsPersistAcrossRestart simulates a process restart: a
// second API instance pointed at the same store and jobs file must resume
// the job under its original ID, so its trend history stays attached to it.
func TestScheduleJobsPersistAcrossRestart(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	authManager, err := auth.NewAuthManager("test_key", "", 1000, "")
	if err != nil {
		t.Fatalf("NewAuthManager: %v", err)
	}
	storePath := filepath.Join(t.TempDir(), "trends.csv")
	jobsPath := storePath + ".jobs.json"

	store1, err := trend.NewCSVStore(storePath)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}
	a1 := NewAPI(authManager)
	if err := a1.SetTrendStore(store1, jobsPath); err != nil {
		t.Fatalf("SetTrendStore: %v", err)
	}

	createResp := doScheduleRequest(t, a1, http.MethodPost, "/api/schedule/create", map[string]interface{}{
		"test_type":        "tcp",
		"server_addr":      "127.0.0.1",
		"server_tcp_port":  s.GetTCPPort(),
		"size":             common.SmallTest,
		"duration":         1,
		"interval_seconds": 3600,
	})
	if createResp.Code != http.StatusOK {
		t.Fatalf("create: got status %d, body: %s", createResp.Code, createResp.Body.String())
	}
	var created scheduledJobSummary
	if err := json.Unmarshal(createResp.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	t.Cleanup(func() { a1.deleteScheduledJob(created.ID) })

	waitForCondition(t, 10*time.Second, func() bool {
		listResp := doScheduleRequest(t, a1, http.MethodGet, "/api/schedule/list", nil)
		var body struct {
			Jobs []scheduledJobSummary `json:"jobs"`
		}
		_ = json.Unmarshal(listResp.Body.Bytes(), &body)
		for _, job := range body.Jobs {
			if job.ID == created.ID {
				return job.RunCount >= 1
			}
		}
		return false
	}, "original job never recorded a run")

	if _, err := os.Stat(jobsPath); err != nil {
		t.Fatalf("expected job definitions to be persisted to %s: %v", jobsPath, err)
	}

	store2, err := trend.NewCSVStore(storePath)
	if err != nil {
		t.Fatalf("NewCSVStore (reload): %v", err)
	}
	a2 := NewAPI(authManager)
	if err := a2.SetTrendStore(store2, jobsPath); err != nil {
		t.Fatalf("SetTrendStore (reload): %v", err)
	}
	t.Cleanup(func() { a2.deleteScheduledJob(created.ID) })

	waitForCondition(t, 10*time.Second, func() bool {
		listResp := doScheduleRequest(t, a2, http.MethodGet, "/api/schedule/list", nil)
		var body struct {
			Jobs []scheduledJobSummary `json:"jobs"`
		}
		_ = json.Unmarshal(listResp.Body.Bytes(), &body)
		for _, job := range body.Jobs {
			if job.ID == created.ID {
				return job.RunCount >= 1
			}
		}
		return false
	}, "resumed job never recorded a run")

	listResp := doScheduleRequest(t, a2, http.MethodGet, "/api/schedule/list", nil)
	var body struct {
		Jobs []scheduledJobSummary `json:"jobs"`
	}
	if err := json.Unmarshal(listResp.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	found := false
	for _, job := range body.Jobs {
		if job.ID == created.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("resumed job list %+v does not contain original job id %s", body.Jobs, created.ID)
	}
}

func TestScheduleMetricsFormat(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	a, _ := newScheduleTestAPI(t)
	createResp := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/create", map[string]interface{}{
		"test_type":        "udp",
		"server_addr":      "127.0.0.1",
		"server_udp_port":  s.GetUDPPort(),
		"size":             common.SmallTest,
		"duration":         1,
		"bandwidth":        10,
		"interval_seconds": 3600,
	})
	if createResp.Code != http.StatusOK {
		t.Fatalf("create: got status %d, body: %s", createResp.Code, createResp.Body.String())
	}
	var created scheduledJobSummary
	if err := json.Unmarshal(createResp.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	t.Cleanup(func() { a.deleteScheduledJob(created.ID) })

	waitForCondition(t, 10*time.Second, func() bool {
		listResp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/list", nil)
		var body struct {
			Jobs []scheduledJobSummary `json:"jobs"`
		}
		_ = json.Unmarshal(listResp.Body.Bytes(), &body)
		for _, job := range body.Jobs {
			if job.ID == created.ID {
				return job.RunCount >= 1
			}
		}
		return false
	}, "job never recorded a run")

	metricsResp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/metrics", nil)
	if metricsResp.Code != http.StatusOK {
		t.Fatalf("metrics: got status %d, body: %s", metricsResp.Code, metricsResp.Body.String())
	}
	out := metricsResp.Body.String()
	for _, want := range []string{
		"netsplain_scheduled_run_count{job_id=\"" + created.ID + "\"",
		"netsplain_scheduled_mean_throughput_mbps{job_id=\"" + created.ID + "\"",
		"# TYPE netsplain_scheduled_mean_throughput_mbps gauge",

		"netsplain_scheduled_mean_throughput_mbps{job_id=\"" + created.ID + "\",test_type=\"udp\",direction=\"upload\"} ",
		"netsplain_scheduled_mean_throughput_mbps{job_id=\"" + created.ID + "\",test_type=\"udp\",direction=\"download\"} ",
		"netsplain_scheduled_packet_loss_percent{job_id=\"" + created.ID + "\",test_type=\"udp\",direction=\"download\"} ",
		"netsplain_scheduled_success{job_id=\"" + created.ID + "\",test_type=\"udp\"} 1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q; got:\n%s", want, out)
		}
	}
}

// The budget for one scheduled run covers two legs when the job is
// bidirectional (the default) and only one when it is one_way.
func TestScheduledRunBudgetWidensForBidirectional(t *testing.T) {
	bidir := scheduledJobConfig{Duration: 10}
	if got, min := scheduledRunBudget(bidir), time.Duration(2*10+40)*time.Second; got < min {
		t.Fatalf("bidirectional budget %v is below the two-leg minimum %v", got, min)
	}
	oneWay := scheduledJobConfig{Duration: 10, OneWay: true}
	if got, want := scheduledRunBudget(oneWay), time.Duration(10+30)*time.Second; got != want {
		t.Fatalf("one_way budget = %v, want the single-leg %v", got, want)
	}
	if scheduledRunBudget(oneWay) >= scheduledRunBudget(bidir) {
		t.Fatal("a one_way run must be budgeted less time than a bidirectional one of the same duration")
	}
}

// The metrics exposition labels every measured gauge by direction, emits a
// download series only for a record that measured one, leaves run_count
// and success unlabelled, and never prints a figure blending the two legs.
func TestScheduleMetricsDirectionLabels(t *testing.T) {
	a, _ := newScheduleTestAPI(t)

	a.scheduleMu.Lock()
	store := a.trendStore
	a.jobs["job-bidir"] = &scheduledJob{cfg: scheduledJobConfig{ID: "job-bidir", TestType: common.TCPTest}, createdAt: time.Now()}
	a.jobs["job-oneway"] = &scheduledJob{cfg: scheduledJobConfig{ID: "job-oneway", TestType: common.UDPTest, OneWay: true}, createdAt: time.Now().Add(time.Second)}
	a.scheduleMu.Unlock()

	bidir := trend.Record{
		JobID: "job-bidir", TestType: common.TCPTest, Success: true,
		MeanThroughput: 943, MinThroughput: 941.2, MaxThroughput: 945.7, PacketLoss: 0.3, MeanJitter: 1.3, MeanLatency: 12.3,
		PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 2,
		HasDownload:        true,
		DownMeanThroughput: 940.1, DownMinThroughput: 936.8, DownMaxThroughput: 942.3, DownPacketLoss: 0.7, DownMeanJitter: 1.7, DownMeanLatency: 12.7,
		DownPacketsLost: 6, DownPacketsReordered: 1, DownPayloadCorrupted: 1,
	}
	oneWay := trend.Record{JobID: "job-oneway", TestType: common.UDPTest, Success: false, Error: "timeout", MeanThroughput: 50.5}
	for _, rec := range []trend.Record{bidir, oneWay} {
		if err := store.Append(rec); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	resp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/metrics", nil)
	if resp.Code != http.StatusOK {
		t.Fatalf("metrics: status %d: %s", resp.Code, resp.Body.String())
	}
	out := resp.Body.String()
	for _, want := range []string{
		`netsplain_scheduled_mean_throughput_mbps{job_id="job-bidir",test_type="tcp",direction="upload"} 943` + "\n",
		`netsplain_scheduled_mean_throughput_mbps{job_id="job-bidir",test_type="tcp",direction="download"} 940.1` + "\n",
		`netsplain_scheduled_min_throughput_mbps{job_id="job-bidir",test_type="tcp",direction="download"} 936.8` + "\n",
		`netsplain_scheduled_max_throughput_mbps{job_id="job-bidir",test_type="tcp",direction="upload"} 945.7` + "\n",
		`netsplain_scheduled_packet_loss_percent{job_id="job-bidir",test_type="tcp",direction="download"} 0.7` + "\n",
		`netsplain_scheduled_packets_lost{job_id="job-bidir",test_type="tcp",direction="upload"} 3` + "\n",
		`netsplain_scheduled_packets_reordered{job_id="job-bidir",test_type="tcp",direction="upload"} 1` + "\n",
		`netsplain_scheduled_payload_corrupted_packets{job_id="job-bidir",test_type="tcp",direction="upload"} 2` + "\n",
		`netsplain_scheduled_packets_lost{job_id="job-bidir",test_type="tcp",direction="download"} 6` + "\n",
		`netsplain_scheduled_packets_reordered{job_id="job-bidir",test_type="tcp",direction="download"} 1` + "\n",
		`netsplain_scheduled_payload_corrupted_packets{job_id="job-bidir",test_type="tcp",direction="download"} 1` + "\n",
		`netsplain_scheduled_mean_jitter_ms{job_id="job-bidir",test_type="tcp",direction="download"} 1.7` + "\n",
		`netsplain_scheduled_mean_latency_ms{job_id="job-bidir",test_type="tcp",direction="download"} 12.7` + "\n",
		`netsplain_scheduled_mean_throughput_mbps{job_id="job-oneway",test_type="udp",direction="upload"} 50.5` + "\n",
		`netsplain_scheduled_success{job_id="job-bidir",test_type="tcp"} 1` + "\n",
		`netsplain_scheduled_success{job_id="job-oneway",test_type="udp"} 0` + "\n",
		`netsplain_scheduled_run_count{job_id="job-bidir",test_type="tcp"} 0` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q; got:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{
		`job_id="job-oneway",test_type="udp",direction="download"`,
		`netsplain_scheduled_success{job_id="job-bidir",test_type="tcp",direction=`,
		`netsplain_scheduled_run_count{job_id="job-bidir",test_type="tcp",direction=`,
		"941.55", "941.5", "941.6",
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("metrics output must not contain %q; got:\n%s", forbidden, out)
		}
	}
}

// A one_way job is passed through to the client as upload-only: its record
// has no download leg, and the job echoes the setting in its summary.
func TestScheduleOneWayJobRecordsNoDownload(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	a, _ := newScheduleTestAPI(t)
	createResp := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/create", map[string]interface{}{
		"test_type":        "tcp",
		"server_addr":      "127.0.0.1",
		"server_tcp_port":  s.GetTCPPort(),
		"size":             common.SmallTest,
		"duration":         1,
		"one_way":          true,
		"interval_seconds": 3600,
	})
	if createResp.Code != http.StatusOK {
		t.Fatalf("create: got status %d, body: %s", createResp.Code, createResp.Body.String())
	}
	var created scheduledJobSummary
	if err := json.Unmarshal(createResp.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	t.Cleanup(func() { a.deleteScheduledJob(created.ID) })
	if !created.OneWay {
		t.Fatalf("job summary must echo one_way, got %+v", created)
	}

	waitForCondition(t, 10*time.Second, func() bool {
		listResp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/list", nil)
		var body struct {
			Jobs []scheduledJobSummary `json:"jobs"`
		}
		_ = json.Unmarshal(listResp.Body.Bytes(), &body)
		for _, job := range body.Jobs {
			if job.ID == created.ID {
				return job.RunCount >= 1
			}
		}
		return false
	}, "job never recorded a run")

	resultsResp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/results?id="+created.ID, nil)
	var results struct {
		Records []trend.Record `json:"records"`
	}
	if err := json.Unmarshal(resultsResp.Body.Bytes(), &results); err != nil {
		t.Fatalf("decode results response: %v", err)
	}
	if len(results.Records) == 0 {
		t.Fatal("expected a trend record")
	}
	rec := results.Records[0]
	if !rec.Success || rec.MeanThroughput <= 0 {
		t.Fatalf("one_way run against a live server must succeed with upload figures: %+v", rec)
	}
	if rec.HasDownload || rec.DownMeanThroughput != 0 {
		t.Fatalf("one_way run must not record a download leg: %+v", rec)
	}
}

// Deleting a job stops a run already in flight (its context is cancelled,
// which the client honours within seconds), waits for it, and does not file
// the aborted run as a measurement of the target.
func TestDeleteScheduledJobStopsInFlightRun(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	a, _ := newScheduleTestAPI(t)
	createResp := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/create", map[string]interface{}{
		"test_type":        "tcp",
		"server_addr":      "127.0.0.1",
		"server_tcp_port":  s.GetTCPPort(),
		"size":             common.SmallTest,
		"duration":         30,
		"interval_seconds": 3600,
	})
	if createResp.Code != http.StatusOK {
		t.Fatalf("create: got status %d, body: %s", createResp.Code, createResp.Body.String())
	}
	var created scheduledJobSummary
	if err := json.Unmarshal(createResp.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	t.Cleanup(func() { a.deleteScheduledJob(created.ID) })

	waitForCondition(t, 5*time.Second, func() bool {
		release, ok := a.tryAcquireTestSlot()
		if ok {
			release()
			return false
		}
		return true
	}, "scheduled run never started")
	time.Sleep(300 * time.Millisecond)

	start := time.Now()
	if !a.deleteScheduledJob(created.ID) {
		t.Fatal("delete reported the job missing")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("delete took %v; it must cancel the in-flight run, not wait for its 30s duration", elapsed)
	}

	switch release, ok := a.tryAcquireTestSlot(); {
	case !ok:
		t.Fatal("the deleted job's run still holds the test slot after delete returned")

	default:
		release()
	}
	a.scheduleMu.Lock()
	store := a.trendStore
	a.scheduleMu.Unlock()
	recs, err := store.Query(created.ID, 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("an aborted run of a deleted job must not be recorded, got %+v", recs)
	}
}

// stableTrendHistory builds history with a small alternating variance
// around throughput: a completely flat history has zero standard
// deviation, which Detect deliberately treats as "not enough information"
// rather than flagging any and every future value as infinitely anomalous.
func stableTrendHistory(n int, jobID string, throughput float64) []trend.Record {
	history := make([]trend.Record, n)
	for i := range history {
		v := throughput - 1
		if i%2 == 0 {
			v = throughput + 1
		}
		history[i] = trend.Record{
			JobID:          jobID,
			Success:        true,
			MeanThroughput: v,
			PacketLoss:     0.1,
			MeanJitter:     0.5,
			MeanLatency:    10,
		}
	}
	return history
}

func TestEvaluateAnomalyDeliversWebhookOnRegression(t *testing.T) {
	received := make(chan []byte, 1)
	webhookServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookServer.Close()

	a, _ := newScheduleTestAPI(t)
	cfg := scheduledJobConfig{ID: "job-regression", TestType: common.TCPTest, ServerAddr: "10.0.0.1"}
	job := &scheduledJob{cfg: cfg, createdAt: time.Now()}

	history := stableTrendHistory(20, cfg.ID, 900)
	regressed := trend.Record{JobID: cfg.ID, Success: true, MeanThroughput: 10, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}

	a.evaluateAnomaly(job, cfg, history, regressed, true, webhookServer.URL, 3.0)

	select {
	case body := <-received:
		var alert struct {
			JobID    string `json:"job_id"`
			Findings []struct {
				Metric string  `json:"metric"`
				Value  float64 `json:"value"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(body, &alert); err != nil {
			t.Fatalf("decode webhook body: %v", err)
		}
		if alert.JobID != cfg.ID {
			t.Fatalf("alert job_id = %q, want %q", alert.JobID, cfg.ID)
		}
		found := false
		for _, f := range alert.Findings {
			if f.Metric == "mean_throughput_mbps" && f.Value == 10 {
				found = true
			}
		}
		if !found {
			t.Fatalf("alert findings %+v missing the mean_throughput_mbps regression", alert.Findings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook was never called")
	}

	summary := job.summary()
	if summary.LastAnomalyAt == nil {
		t.Fatal("job summary did not record LastAnomalyAt")
	}
	if len(summary.LastFindings) == 0 {
		t.Fatal("job summary did not record LastFindings")
	}
}

func TestEvaluateAnomalySkipsWhenDisabled(t *testing.T) {
	called := make(chan struct{}, 1)
	webhookServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookServer.Close()

	a, _ := newScheduleTestAPI(t)
	cfg := scheduledJobConfig{ID: "job-disabled", TestType: common.TCPTest, ServerAddr: "10.0.0.1"}
	job := &scheduledJob{cfg: cfg, createdAt: time.Now()}
	history := stableTrendHistory(20, cfg.ID, 900)
	regressed := trend.Record{JobID: cfg.ID, Success: true, MeanThroughput: 10}

	a.evaluateAnomaly(job, cfg, history, regressed, false, webhookServer.URL, 3.0)

	a.evaluateAnomaly(job, cfg, history, regressed, true, "", 3.0)

	select {
	case <-called:
		t.Fatal("webhook must not be called when alerting is disabled or no webhook is configured")
	case <-time.After(200 * time.Millisecond):
	}
	if job.summary().LastAnomalyAt != nil {
		t.Fatal("job summary must not record an anomaly when alerting is skipped")
	}
}

func TestEvaluateAnomalyNoFindingsNoAlert(t *testing.T) {
	called := make(chan struct{}, 1)
	webhookServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookServer.Close()

	a, _ := newScheduleTestAPI(t)
	cfg := scheduledJobConfig{ID: "job-normal", TestType: common.TCPTest, ServerAddr: "10.0.0.1"}
	job := &scheduledJob{cfg: cfg, createdAt: time.Now()}
	history := stableTrendHistory(20, cfg.ID, 900)
	normal := trend.Record{JobID: cfg.ID, Success: true, MeanThroughput: 901, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}

	a.evaluateAnomaly(job, cfg, history, normal, true, webhookServer.URL, 3.0)

	select {
	case <-called:
		t.Fatal("webhook must not be called for a value within the learned baseline")
	case <-time.After(200 * time.Millisecond):
	}
}

// TestScheduleJobAlertWebhookOverridesServerDefault runs a real job against
// a live server with a tiny anomaly threshold, so ordinary measurement
// noise reliably triggers an alert, and confirms it is delivered to the
// job's own alert_webhook rather than the server-wide default.
func TestScheduleJobAlertWebhookOverridesServerDefault(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	defaultCalled := make(chan struct{}, 16)
	defaultServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defaultCalled <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer defaultServer.Close()

	jobCalled := make(chan struct{}, 16)
	jobServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jobCalled <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer jobServer.Close()

	a, _ := newScheduleTestAPI(t)
	a.SetAlertDefaults(true, defaultServer.URL, 3.0)

	createResp := doScheduleRequest(t, a, http.MethodPost, "/api/schedule/create", map[string]interface{}{
		"test_type":         "tcp",
		"server_addr":       "127.0.0.1",
		"server_tcp_port":   s.GetTCPPort(),
		"size":              common.SmallTest,
		"duration":          1,
		"interval_seconds":  1,
		"alert_webhook":     jobServer.URL,
		"anomaly_threshold": 0.0001,
	})
	if createResp.Code != http.StatusOK {
		t.Fatalf("create: got status %d, body: %s", createResp.Code, createResp.Body.String())
	}
	var created scheduledJobSummary
	if err := json.Unmarshal(createResp.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	t.Cleanup(func() { a.deleteScheduledJob(created.ID) })

	waitForCondition(t, 40*time.Second, func() bool {
		listResp := doScheduleRequest(t, a, http.MethodGet, "/api/schedule/list", nil)
		var body struct {
			Jobs []scheduledJobSummary `json:"jobs"`
		}
		_ = json.Unmarshal(listResp.Body.Bytes(), &body)
		for _, job := range body.Jobs {
			if job.ID == created.ID {
				return job.RunCount > 6
			}
		}
		return false
	}, "job never accumulated enough runs to form a baseline")

	select {
	case <-jobCalled:
	case <-time.After(10 * time.Second):
		t.Fatal("the job's own alert_webhook was never called")
	}
	select {
	case <-defaultCalled:
		t.Fatal("the server-wide default webhook must not be called when the job sets its own alert_webhook")
	default:
	}
}

// waitForCondition polls cond until it returns true or timeout elapses.
func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool, failMsg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(failMsg)
}
