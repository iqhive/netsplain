package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"

	"github.com/iqhive/netsplain/pkg/anomaly"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/trend"
)

// anomalyHistoryWindow bounds how many of a job's past records are read
// back to learn its baseline: enough to smooth out normal noise without an
// unbounded query cost as a job accumulates months of history.
const anomalyHistoryWindow = 50

// scheduledJobConfig is a scheduled job's immutable definition: everything
// needed to run it again, and the only part persisted to jobsFilePath so a
// restarted process can resume every job it had before, rather than losing
// the schedule along with the process.
type scheduledJobConfig struct {
	ID              string          `json:"id"`
	TestType        common.TestType `json:"test_type"`
	ServerAddr      string          `json:"server_addr"`
	ServerTCPPort   int             `json:"server_tcp_port"`
	ServerTLSPort   int             `json:"server_tls_port"`
	ServerUDPPort   int             `json:"server_udp_port"`
	Size            common.TestSize `json:"size"`
	PayloadSize     int             `json:"payload_size"`
	Parallel        int             `json:"parallel"`
	Duration        int             `json:"duration"`
	BufferSize      int             `json:"buffer_size"`
	Bandwidth       int             `json:"bandwidth"`
	Verbose         bool            `json:"verbose"`
	UseTLS          bool            `json:"use_tls"`
	UseIPv6         bool            `json:"use_ipv6"`
	IntervalSeconds int             `json:"interval_seconds"`
	// OneWay runs the test upload-only. The default (false) also measures
	// the download leg on the same connection, so each run takes about
	// twice Duration and its trend record carries the Down* fields.
	OneWay bool `json:"one_way"`
	// MaxRuns stops scheduling further runs once reached; 0 means
	// unlimited.
	MaxRuns int `json:"max_runs"`
	// NoFastOpen disables TCP Fast Open for this job's TCP streams.
	NoFastOpen bool `json:"no_fast_open,omitempty"`
	// Investigate selects off, auto (detector-triggered) or all for TCP jobs.
	// Results stay on the job rather than in the trend store. Omitted means off.
	Investigate common.InvestigateMode `json:"investigate,omitempty"`

	// AlertWebhook overrides the server's --alert-webhook default for this
	// job alone (e.g. to route it to a different Slack channel); empty
	// means use the server default. AnomalyThreshold likewise overrides
	// --anomaly-threshold; 0 means use the server default. Both are inert
	// unless anomaly alerting is enabled server-wide via --anomaly-alert.
	AlertWebhook     string  `json:"alert_webhook,omitempty"`
	AnomalyThreshold float64 `json:"anomaly_threshold,omitempty"`
}

// scheduledJob is a job's runtime state: cfg plus the mutable counters a
// caller can query and the cancel func that stops its goroutine.
type scheduledJob struct {
	cfg    scheduledJobConfig
	cancel context.CancelFunc
	// stopped is closed when the job's goroutine has returned, so a delete
	// can wait for an in-flight run to stop instead of leaving it writing to
	// a trend store the caller may be about to remove.
	stopped chan struct{}

	mu            sync.Mutex
	createdAt     time.Time
	runCount      int
	lastRun       time.Time
	lastError     string
	done          bool // true once MaxRuns has been reached
	lastAnomalyAt time.Time
	lastFindings  []anomaly.Finding
	// lastProblems and lastInvestigations are the latest run's detected
	// problems and investigation results (Investigate jobs only).
	lastProblems       []common.DetectedProblem
	lastInvestigations []common.TestResult
}

// scheduledJobSummary is what /api/schedule/list and /api/schedule/create
// report: cfg plus a snapshot of the mutable state.
type scheduledJobSummary struct {
	scheduledJobConfig
	CreatedAt     time.Time         `json:"created_at"`
	RunCount      int               `json:"run_count"`
	LastRun       *time.Time        `json:"last_run,omitempty"`
	LastError     string            `json:"last_error,omitempty"`
	Done          bool              `json:"done"`
	LastAnomalyAt *time.Time        `json:"last_anomaly_at,omitempty"`
	LastFindings  []anomaly.Finding `json:"last_findings,omitempty"`
	// LastProblems / LastInvestigations: see scheduledJob.
	LastProblems       []common.DetectedProblem `json:"last_problems,omitempty"`
	LastInvestigations []common.TestResult      `json:"last_investigations,omitempty"`
}

func (j *scheduledJob) summary() scheduledJobSummary {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := scheduledJobSummary{
		scheduledJobConfig: j.cfg,
		CreatedAt:          j.createdAt,
		RunCount:           j.runCount,
		LastError:          j.lastError,
		Done:               j.done,
		LastFindings:       j.lastFindings,
		LastProblems:       j.lastProblems,
		LastInvestigations: j.lastInvestigations,
	}
	if !j.lastRun.IsZero() {
		lastRun := j.lastRun
		s.LastRun = &lastRun
	}
	if !j.lastAnomalyAt.IsZero() {
		lastAnomalyAt := j.lastAnomalyAt
		s.LastAnomalyAt = &lastAnomalyAt
	}
	return s
}

// SetTrendStore enables scheduled testing: store is where every scheduled
// run's result is recorded, and jobsFilePath is where job definitions are
// persisted so they survive a restart. Any jobs already in jobsFilePath are
// loaded and started immediately. Calling this more than once replaces the
// store and reloads jobs from the new path; existing running jobs are left
// untouched (call it once, at startup).
func (a *API) SetTrendStore(store trend.Store, jobsFilePath string) error {
	a.scheduleMu.Lock()
	a.trendStore = store
	a.jobsFilePath = jobsFilePath
	if a.jobs == nil {
		a.jobs = make(map[string]*scheduledJob)
	}
	a.scheduleMu.Unlock()
	return a.loadPersistedJobs()
}

// SetAlertDefaults enables or disables anomaly alerting for every scheduled
// job (a job's own AlertWebhook/AnomalyThreshold, if set, override webhook
// and threshold below for that job alone). Call it once at startup, from
// the same --anomaly-alert/--alert-webhook/--anomaly-threshold flags every
// job falls back to.
func (a *API) SetAlertDefaults(enabled bool, webhook string, threshold float64) {
	a.scheduleMu.Lock()
	a.anomalyAlert = enabled
	a.defaultWebhook = webhook
	a.defaultThreshold = threshold
	a.scheduleMu.Unlock()
}

func randomJobID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("job-%x", b), nil
}

// validateScheduledJobConfig rejects a config the scheduler could not run,
// before it is ever persisted or started.
func validateScheduledJobConfig(cfg scheduledJobConfig) error {
	switch cfg.TestType {
	case common.TCPTest, common.UDPTest:
	default:
		return fmt.Errorf("test_type must be %q or %q", common.TCPTest, common.UDPTest)
	}
	if cfg.ServerAddr == "" {
		return fmt.Errorf("server_addr is required")
	}
	if cfg.IntervalSeconds <= 0 {
		return fmt.Errorf("interval_seconds must be greater than 0")
	}
	if int64(cfg.IntervalSeconds) > math.MaxInt64/int64(time.Second) {
		return fmt.Errorf("interval_seconds exceeds the maximum supported duration")
	}
	if cfg.MaxRuns < 0 {
		return fmt.Errorf("max_runs must not be negative")
	}
	if cfg.AnomalyThreshold < 0 {
		return fmt.Errorf("anomaly_threshold must not be negative")
	}
	investigate, err := common.ParseInvestigateMode(string(cfg.Investigate))
	if err != nil {
		return fmt.Errorf("investigate: %w", err)
	}

	if cfg.TestType != common.TCPTest && investigate != common.InvestigateOff {
		return fmt.Errorf("investigate is only supported for %q jobs", common.TCPTest)
	}
	return validateTestLimits(cfg.Duration, cfg.PayloadSize)
}

// createScheduledJob validates, stores, persists and starts a new job. If
// cfg.ID is empty one is generated; a caller restoring a persisted job
// passes its existing ID so it keeps the same identity (and trend records)
// across a restart.
func (a *API) createScheduledJob(cfg scheduledJobConfig) (*scheduledJob, error) {
	return a.startScheduledJob(cfg, true)
}

// Restoring definitions starts jobs without rewriting the source file while
// it is still being loaded, or discarding definitions rejected by this binary.
func (a *API) startScheduledJob(cfg scheduledJobConfig, persist bool) (*scheduledJob, error) {
	if err := validateScheduledJobConfig(cfg); err != nil {
		return nil, err
	}

	cfg.Investigate, _ = common.ParseInvestigateMode(string(cfg.Investigate))
	a.scheduleMu.Lock()
	if a.trendStore == nil {
		a.scheduleMu.Unlock()
		return nil, fmt.Errorf("scheduled testing is disabled: no trend store configured (set --store)")
	}
	if cfg.ID == "" {
		id, err := randomJobID()
		if err != nil {
			a.scheduleMu.Unlock()
			return nil, fmt.Errorf("generate job id: %w", err)
		}
		cfg.ID = id
	}
	if _, exists := a.jobs[cfg.ID]; exists {
		a.scheduleMu.Unlock()
		return nil, fmt.Errorf("job %q already exists", cfg.ID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &scheduledJob{cfg: cfg, cancel: cancel, stopped: make(chan struct{}), createdAt: time.Now()}
	a.jobs[cfg.ID] = job
	a.scheduleMu.Unlock()

	go a.runScheduledJob(ctx, job)

	if persist {
		if err := a.persistJobsLocked(); err != nil {
			iqlog.Errorf("persist scheduled jobs: %v", err)
		}
	}
	return job, nil
}

// deleteScheduledJob stops and removes a job, waiting for any run in
// flight to stop (its context is cancelled, so the client aborts within a
// few seconds rather than finishing the measurement). It reports whether
// the job existed.
func (a *API) deleteScheduledJob(id string) bool {
	a.scheduleMu.Lock()
	job, ok := a.jobs[id]
	if ok {
		delete(a.jobs, id)
	}
	a.scheduleMu.Unlock()
	if !ok {
		return false
	}
	job.cancel()
	if job.stopped != nil {
		<-job.stopped
	}
	if err := a.persistJobsLocked(); err != nil {
		iqlog.Errorf("persist scheduled jobs: %v", err)
	}
	return true
}

// listScheduledJobs returns every job's summary, oldest first.
func (a *API) listScheduledJobs() []scheduledJobSummary {
	a.scheduleMu.Lock()
	jobs := make([]*scheduledJob, 0, len(a.jobs))
	for _, job := range a.jobs {
		jobs = append(jobs, job)
	}
	a.scheduleMu.Unlock()

	sort.Slice(jobs, func(i, j int) bool { return jobs[i].createdAt.Before(jobs[j].createdAt) })
	summaries := make([]scheduledJobSummary, len(jobs))
	for i, job := range jobs {
		summaries[i] = job.summary()
	}
	return summaries
}

// runScheduledJob runs cfg once immediately (so a caller sees a first data
// point right away) and then on every tick of its interval, until ctx is
// cancelled or MaxRuns is reached.
func (a *API) runScheduledJob(ctx context.Context, job *scheduledJob) {
	if job.stopped != nil {
		defer close(job.stopped)
	}
	a.runScheduledJobOnce(ctx, job)
	if job.reachedMaxRuns() {
		return
	}

	ticker := time.NewTicker(time.Duration(job.cfg.IntervalSeconds) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.runScheduledJobOnce(ctx, job)
			if job.reachedMaxRuns() {
				return
			}
		}
	}
}

func (j *scheduledJob) reachedMaxRuns() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cfg.MaxRuns > 0 && j.runCount >= j.cfg.MaxRuns {
		j.done = true
		return true
	}
	return false
}

// scheduledRunBudget is how long one run of cfg may take before it is
// abandoned: the measurement itself plus generous headroom for connection
// setup, the result exchange and the client's own grace periods. A
// bidirectional run measures two legs of Duration each, and its download
// leg adds a handshake (UDP) or trailer exchange, so it gets twice the
// measurement time and extra headroom.
func scheduledRunBudget(cfg scheduledJobConfig) time.Duration {
	budget := time.Duration(2*cfg.Duration+40) * time.Second
	if cfg.OneWay {
		budget = time.Duration(cfg.Duration+30) * time.Second
	}

	if cfg.Investigate != common.InvestigateOff {
		budget += client.DefaultInvestigationBudget
	}
	return budget
}

// runScheduledJobOnce runs cfg's test exactly once and records the outcome,
// success or failure, to the trend store. A foreground test already holding
// the test slot is not interrupted: this run is skipped and retried on the
// next tick instead of corrupting either measurement by sharing the NIC and
// CPU. jobCtx is the job's lifetime: deleting the job cancels a run in
// flight, and such an aborted run is not recorded (it is not a measurement
// of the target, and the job it would be filed under no longer exists).
func (a *API) runScheduledJobOnce(jobCtx context.Context, job *scheduledJob) {
	release, ok := a.tryAcquireTestSlot()
	if !ok {
		return
	}
	defer release()

	cfg := job.cfg
	ctx, cancel := context.WithTimeout(jobCtx, scheduledRunBudget(cfg))
	defer cancel()

	var result *common.TestResult
	var err error
	var problems []common.DetectedProblem
	var investigations []common.TestResult
	switch cfg.TestType {
	case common.TCPTest:
		var c *client.Client
		c, result, err = a.runTCPTest(ctx, cfg.ServerAddr, cfg.ServerTCPPort, cfg.ServerTLSPort, cfg.Size, cfg.PayloadSize, cfg.Parallel, cfg.Duration, cfg.BufferSize, cfg.Verbose, cfg.UseTLS, cfg.UseIPv6, 0, 0, 0, cfg.OneWay, cfg.NoFastOpen)
		if err == nil && result != nil && cfg.Investigate != common.InvestigateOff {
			problems, investigations = c.RunInvestigations(ctx, client.InvestigationOptions{
				Mode:    cfg.Investigate,
				Address: result.Address,
				Results: []common.TestResult{*result},
			})
		}
	case common.UDPTest:
		result, err = a.RunUDPTest(ctx, cfg.ServerAddr, cfg.ServerUDPPort, cfg.Size, cfg.PayloadSize, cfg.Duration, cfg.Bandwidth, cfg.Verbose, cfg.UseTLS, cfg.UseIPv6, 0, 0, 0, cfg.OneWay)
	default:
		err = fmt.Errorf("unsupported scheduled test_type %q", cfg.TestType)
	}
	if jobCtx.Err() != nil {
		return
	}

	job.mu.Lock()
	job.runCount++
	job.lastRun = time.Now()
	switch {
	case err != nil:
		job.lastError = err.Error()

	default:
		job.lastError = ""
	}
	if cfg.Investigate != common.InvestigateOff {
		job.lastProblems, job.lastInvestigations = problems, investigations
	}
	job.mu.Unlock()

	a.scheduleMu.Lock()
	store := a.trendStore
	alertEnabled := a.anomalyAlert
	webhook := cfg.AlertWebhook
	if webhook == "" {
		webhook = a.defaultWebhook
	}
	threshold := cfg.AnomalyThreshold
	if threshold <= 0 {
		threshold = a.defaultThreshold
	}
	a.scheduleMu.Unlock()
	if store == nil {
		return
	}

	// History must be read before the new record is appended, or the
	// baseline would be learning from the very value it is about to judge.
	var history []trend.Record
	if alertEnabled && webhook != "" {
		history, _ = store.Query(cfg.ID, anomalyHistoryWindow)
	}

	rec := trend.FromResult(cfg.ID, cfg.ServerAddr, result, err)
	if appendErr := store.Append(rec); appendErr != nil {
		iqlog.Errorf("append trend record for job %s: %v", cfg.ID, appendErr)
	}

	a.evaluateAnomaly(job, cfg, history, rec, alertEnabled, webhook, threshold)
}

// evaluateAnomaly checks rec against a baseline learned from history (the
// job's records strictly before rec) and, if any metric deviates by at
// least threshold standard deviations, records the findings on job and
// delivers a webhook alert. Split out from runScheduledJobOnce so this
// wiring is testable with synthetic history and results, independent of a
// live network test.
func (a *API) evaluateAnomaly(job *scheduledJob, cfg scheduledJobConfig, history []trend.Record, rec trend.Record, alertEnabled bool, webhook string, threshold float64) {
	if !alertEnabled || webhook == "" {
		return
	}
	findings := anomaly.Detect(history, rec, threshold)
	if len(findings) == 0 {
		return
	}

	job.mu.Lock()
	job.lastAnomalyAt = time.Now()
	job.lastFindings = findings
	job.mu.Unlock()

	go func() {
		alert := anomaly.Alert{
			JobID:      cfg.ID,
			TestType:   string(cfg.TestType),
			ServerAddr: cfg.ServerAddr,
			Timestamp:  time.Now(),
			Findings:   findings,
		}
		if err := anomaly.PostWebhook(webhook, alert); err != nil {
			iqlog.Errorf("post anomaly alert for job %s: %v", cfg.ID, err)
		}
	}()
}

// persistJobsLocked writes every current job's config to jobsFilePath as
// JSON. Despite the name it takes scheduleMu itself; call it without
// already holding that lock.
func (a *API) persistJobsLocked() error {
	a.scheduleMu.Lock()
	defer a.scheduleMu.Unlock()
	path := a.jobsFilePath
	cfgs := make([]scheduledJobConfig, 0, len(a.jobs))
	for _, job := range a.jobs {
		cfgs = append(cfgs, job.cfg)
	}

	if path == "" {
		return nil
	}
	body, err := json.MarshalIndent(cfgs, "", "  ")
	if err != nil {
		return err
	}

	f, err := os.CreateTemp(filepath.Dir(path), ".netsplain-jobs-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return replaceFile(f.Name(), path)
}

// loadPersistedJobs reads jobsFilePath (if it exists) and starts every job
// it names, keeping each one's original ID so its trend history stays
// attached to it across the restart. A job whose config the current
// binary rejects is skipped and logged rather than blocking every
// other job from resuming.
func (a *API) loadPersistedJobs() error {
	a.scheduleMu.Lock()
	path := a.jobsFilePath
	a.scheduleMu.Unlock()
	if path == "" {
		return nil
	}

	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read scheduled jobs file %s: %w", path, err)
	}

	var cfgs []scheduledJobConfig
	if err := json.Unmarshal(body, &cfgs); err != nil {
		return fmt.Errorf("parse scheduled jobs file %s: %w", path, err)
	}
	for _, cfg := range cfgs {
		if _, err := a.startScheduledJob(cfg, false); err != nil {
			iqlog.Errorf("resume scheduled job %s: %v", cfg.ID, err)
		}
	}
	return nil
}

// handleScheduleCreate handles POST /api/schedule/create.
func (a *API) handleScheduleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg scheduledJobConfig
	if err := decodeJSONBody(w, r, &cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	cfg.ID = ""

	job, err := a.createScheduledJob(cfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, job.summary())
}

// handleScheduleList handles GET /api/schedule/list.
func (a *API) handleScheduleList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"jobs": a.listScheduledJobs()})
}

// handleScheduleDelete handles POST /api/schedule/delete.
func (a *API) handleScheduleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var params struct {
		ID string `json:"id"`
	}
	if err := decodeJSONBody(w, r, &params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !a.deleteScheduledJob(params.ID) {
		http.Error(w, fmt.Sprintf("job %q not found", params.ID), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleScheduleResults handles GET /api/schedule/results?id=...&limit=N.
// id is optional (all jobs when omitted); limit is optional (all matching
// records when omitted or <= 0).
func (a *API) handleScheduleResults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.scheduleMu.Lock()
	store := a.trendStore
	a.scheduleMu.Unlock()
	if store == nil {
		http.Error(w, "scheduled testing is disabled: no trend store configured (set --store)", http.StatusBadRequest)
		return
	}

	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			http.Error(w, "limit must be a non-negative integer", http.StatusBadRequest)
			return
		}
		limit = n
	}

	records, err := store.Query(r.URL.Query().Get("id"), limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"records": records})
}

// handleScheduleMetrics handles GET /api/schedule/metrics: the latest
// result of every scheduled job, in Prometheus text exposition format, so
// a scrape-based alerting pipeline can watch scheduled trends without
// polling the JSON results endpoint.
func (a *API) handleScheduleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.scheduleMu.Lock()
	store := a.trendStore
	a.scheduleMu.Unlock()
	if store == nil {
		http.Error(w, "scheduled testing is disabled: no trend store configured (set --store)", http.StatusBadRequest)
		return
	}

	jobs := a.listScheduledJobs()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")

	fmt.Fprintln(w, "# HELP netsplain_scheduled_run_count Number of times a scheduled job has run.")
	fmt.Fprintln(w, "# TYPE netsplain_scheduled_run_count counter")
	for _, job := range jobs {
		fmt.Fprintf(w, "netsplain_scheduled_run_count{job_id=%q,test_type=%q} %d\n", job.ID, job.TestType, job.RunCount)
	}

	// One latest record per job, fetched once rather than once per gauge.
	type jobRecord struct {
		job scheduledJobSummary
		rec trend.Record
	}
	var latest []jobRecord
	for _, job := range jobs {
		records, err := store.Query(job.ID, 1)
		if err != nil || len(records) == 0 {
			continue
		}
		latest = append(latest, jobRecord{job: job, rec: records[len(records)-1]})
	}

	valueGauges := []struct {
		name     string
		up, down func(trend.Record) float64
	}{
		{"mean_throughput_mbps", func(r trend.Record) float64 { return r.MeanThroughput }, func(r trend.Record) float64 { return r.DownMeanThroughput }},
		{"min_throughput_mbps", func(r trend.Record) float64 { return r.MinThroughput }, func(r trend.Record) float64 { return r.DownMinThroughput }},
		{"max_throughput_mbps", func(r trend.Record) float64 { return r.MaxThroughput }, func(r trend.Record) float64 { return r.DownMaxThroughput }},
		{"packet_loss_percent", func(r trend.Record) float64 { return r.PacketLoss }, func(r trend.Record) float64 { return r.DownPacketLoss }},
		{"packets_lost", func(r trend.Record) float64 { return r.PacketsLost }, func(r trend.Record) float64 { return r.DownPacketsLost }},
		{"packets_reordered", func(r trend.Record) float64 { return r.PacketsReordered }, func(r trend.Record) float64 { return r.DownPacketsReordered }},
		{"payload_corrupted_packets", func(r trend.Record) float64 { return r.PayloadCorrupted }, func(r trend.Record) float64 { return r.DownPayloadCorrupted }},
		{"mean_jitter_ms", func(r trend.Record) float64 { return r.MeanJitter }, func(r trend.Record) float64 { return r.DownMeanJitter }},
		{"mean_latency_ms", func(r trend.Record) float64 { return r.MeanLatency }, func(r trend.Record) float64 { return r.DownMeanLatency }},
	}
	for _, g := range valueGauges {
		fmt.Fprintf(w, "# HELP netsplain_scheduled_%s Most recent scheduled run's %s, per direction (upload = client to server, download = server to client).\n", g.name, g.name)
		fmt.Fprintf(w, "# TYPE netsplain_scheduled_%s gauge\n", g.name)
		for _, jr := range latest {
			fmt.Fprintf(w, "netsplain_scheduled_%s{job_id=%q,test_type=%q,direction=%q} %v\n", g.name, jr.job.ID, jr.job.TestType, common.DirectionUpload, g.up(jr.rec))
			if jr.rec.HasDownload {
				fmt.Fprintf(w, "netsplain_scheduled_%s{job_id=%q,test_type=%q,direction=%q} %v\n", g.name, jr.job.ID, jr.job.TestType, common.DirectionDownload, g.down(jr.rec))
			}
		}
	}

	fmt.Fprintln(w, "# HELP netsplain_scheduled_success Whether the most recent scheduled run succeeded (1) or failed (0).")
	fmt.Fprintln(w, "# TYPE netsplain_scheduled_success gauge")
	for _, jr := range latest {
		v := 0
		if jr.rec.Success {
			v = 1
		}
		fmt.Fprintf(w, "netsplain_scheduled_success{job_id=%q,test_type=%q} %d\n", jr.job.ID, jr.job.TestType, v)
	}
}
