package anomaly

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/trend"
)

func stableHistory(n int, throughput float64) []trend.Record {
	history := make([]trend.Record, n)
	for i := range history {
		history[i] = trend.Record{
			Success:        true,
			MeanThroughput: throughput,
			PacketLoss:     0.1,
			MeanJitter:     0.5,
			MeanLatency:    10,
		}
	}
	return history
}

func TestDetectNoFindingsWhenWithinBaseline(t *testing.T) {
	history := stableHistory(10, 900)
	latest := trend.Record{Success: true, MeanThroughput: 905, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}
	if findings := Detect(history, latest, 3.0); len(findings) != 0 {
		t.Fatalf("expected no findings for a value close to baseline, got %+v", findings)
	}
}

func TestDetectRequiresMinimumSamples(t *testing.T) {
	history := stableHistory(MinBaselineSamples-1, 900)

	latest := trend.Record{Success: true, MeanThroughput: 10, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}
	if findings := Detect(history, latest, 3.0); len(findings) != 0 {
		t.Fatalf("expected no findings below MinBaselineSamples, got %+v", findings)
	}
}

func TestDetectSkipsZeroVarianceBaseline(t *testing.T) {
	history := stableHistory(10, 900)
	latest := trend.Record{Success: true, MeanThroughput: 901, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}
	if findings := Detect(history, latest, 0.001); len(findings) != 0 {
		t.Fatalf("expected zero-variance metrics to be skipped, got %+v", findings)
	}
}

func TestDetectFlagsRegressionAndImprovement(t *testing.T) {
	history := make([]trend.Record, 0, 20)
	for i := 0; i < 20; i++ {
		v := 899.0
		if i%2 == 0 {
			v = 901.0
		}
		history = append(history, trend.Record{Success: true, MeanThroughput: v, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10})
	}

	regressed := trend.Record{Success: true, MeanThroughput: 100, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}
	findings := Detect(history, regressed, 3.0)
	if len(findings) != 1 || findings[0].Metric != MetricMeanThroughput {
		t.Fatalf("expected exactly one mean_throughput finding for a regression, got %+v", findings)
	}
	if findings[0].Value != 100 {
		t.Fatalf("finding value = %v, want 100", findings[0].Value)
	}

	improved := trend.Record{Success: true, MeanThroughput: 5000, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}
	findings = Detect(history, improved, 3.0)
	if len(findings) != 1 || findings[0].Metric != MetricMeanThroughput {
		t.Fatalf("expected an implausible improvement to also be flagged, got %+v", findings)
	}
}

func TestDetectSkipsFailedRuns(t *testing.T) {
	history := stableHistory(10, 900)
	latest := trend.Record{Success: false, Error: "connection refused"}
	if findings := Detect(history, latest, 3.0); findings != nil {
		t.Fatalf("a failed run must not be scored for anomalies, got %+v", findings)
	}
}

func TestDetectFindingsAreSortedByMetric(t *testing.T) {
	history := make([]trend.Record, 0, 20)
	for i := 0; i < 20; i++ {
		v := 0.0
		if i%2 == 0 {
			v = 0.2
		}
		history = append(history, trend.Record{
			Success:        true,
			MeanThroughput: 900 + v,
			PacketLoss:     v,
			MeanJitter:     0.5 + v,
			MeanLatency:    10 + v,
		})
	}
	latest := trend.Record{Success: true, MeanThroughput: 1, PacketLoss: 99, MeanJitter: 500, MeanLatency: 5000}
	findings := Detect(history, latest, 2.0)
	if len(findings) < 2 {
		t.Fatalf("expected multiple findings, got %+v", findings)
	}
	for i := 1; i < len(findings); i++ {
		if findings[i-1].Metric >= findings[i].Metric {
			t.Fatalf("findings not sorted by metric: %+v", findings)
		}
	}
}

// bidirHistory is n successful bidirectional runs whose upload throughput
// is perfectly flat (so the upload baseline has zero variance and is
// skipped) while the download throughput alternates around downloadMean.
func bidirHistory(n int, uploadMean, downloadMean float64) []trend.Record {
	history := make([]trend.Record, n)
	for i := range history {
		d := downloadMean - 1
		if i%2 == 0 {
			d = downloadMean + 1
		}
		history[i] = trend.Record{
			Success:            true,
			MeanThroughput:     uploadMean,
			PacketLoss:         0.1,
			MeanJitter:         0.5,
			MeanLatency:        10,
			HasDownload:        true,
			DownMeanThroughput: d,
			DownPacketLoss:     0.2,
			DownMeanJitter:     0.6,
			DownMeanLatency:    11,
		}
	}
	return history
}

// A download baseline is learned only from runs that measured a download:
// one-way rows carry zero Down* fields and would otherwise drag the mean
// toward zero and manufacture variance.
func TestComputeBaselineIgnoresOneWayRunsForDownloadMetrics(t *testing.T) {
	history := append(stableHistory(10, 900), bidirHistory(6, 900, 800)...)

	down := computeBaseline(MetricDownMeanThroughput, history)
	if down.Samples != 6 {
		t.Fatalf("download baseline counted %d samples, want only the 6 bidirectional runs", down.Samples)
	}
	if down.Mean != 800 {
		t.Fatalf("download baseline mean = %v, want 800 (one-way zeros must not be averaged in)", down.Mean)
	}

	up := computeBaseline(MetricMeanThroughput, history)
	if up.Samples != 16 || up.Mean != 900 {
		t.Fatalf("upload baseline = %+v, want all 16 runs at 900", up)
	}
}

// A latest run without a download leg is never scored on download metrics,
// even against a history full of them, and a history of one-way runs can
// never produce a download finding.
func TestDetectSkipsDownloadMetricsWithoutDownload(t *testing.T) {
	oneWayLatest := trend.Record{Success: true, MeanThroughput: 900, PacketLoss: 0.1, MeanJitter: 0.5, MeanLatency: 10}

	if findings := Detect(bidirHistory(20, 900, 800), oneWayLatest, 0.5); len(findings) != 0 {
		t.Fatalf("a one-way run must not be scored on download metrics, got %+v", findings)
	}

	bidirLatest := oneWayLatest
	bidirLatest.HasDownload = true
	bidirLatest.DownMeanThroughput = 1
	if findings := Detect(stableHistory(20, 900), bidirLatest, 0.5); len(findings) != 0 {
		t.Fatalf("one-way history has no download baseline to flag against, got %+v", findings)
	}
}

// A drop on the download leg is flagged on its own metric while a flat
// upload series stays silent: the two legs are judged independently.
func TestDetectFlagsDownloadDropWhileUploadFlat(t *testing.T) {
	history := bidirHistory(20, 900, 800)
	latest := history[0]
	latest.DownMeanThroughput = 100

	findings := Detect(history, latest, 3.0)
	if len(findings) != 1 || findings[0].Metric != MetricDownMeanThroughput {
		t.Fatalf("expected exactly one %s finding, got %+v", MetricDownMeanThroughput, findings)
	}
	if findings[0].Value != 100 || findings[0].Baseline.Mean != 800 || findings[0].Baseline.Samples != 20 {
		t.Fatalf("finding = %+v, want value 100 against a 20-sample baseline of 800", findings[0])
	}

	history = make([]trend.Record, 0, 20)
	for i := 0; i < 20; i++ {
		r := bidirHistory(1, 900, 800)[0]
		switch {
		case i%2 == 0:
			r.MeanThroughput = 901

		default:
			r.MeanThroughput = 899
		}
		r.DownMeanThroughput = 800
		history = append(history, r)
	}
	latest = history[0]
	latest.MeanThroughput = 100
	findings = Detect(history, latest, 3.0)
	if len(findings) != 1 || findings[0].Metric != MetricMeanThroughput {
		t.Fatalf("expected exactly one %s finding, got %+v", MetricMeanThroughput, findings)
	}
}

func TestPostWebhookDeliversAlert(t *testing.T) {
	var received Alert
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("got method %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("got Content-Type %q, want application/json", ct)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode webhook body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	alert := Alert{
		JobID:      "job-1",
		TestType:   "tcp",
		ServerAddr: "10.0.0.1",
		Timestamp:  time.Now().UTC().Truncate(time.Second),
		Findings: []Finding{
			{Metric: MetricMeanThroughput, Value: 100, ZScore: 5, Baseline: Baseline{Metric: MetricMeanThroughput, Mean: 900, StdDev: 10, Samples: 20}},
		},
	}
	if err := PostWebhook(server.URL, alert); err != nil {
		t.Fatalf("PostWebhook: %v", err)
	}

	if received.JobID != alert.JobID || len(received.Findings) != 1 {
		t.Fatalf("webhook received %+v, want %+v", received, alert)
	}
	if received.Findings[0].ZScore != 5 {
		t.Fatalf("got z-score %v, want 5", received.Findings[0].ZScore)
	}
}

func TestPostWebhookReportsNonOKStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	if err := PostWebhook(server.URL, Alert{JobID: "job-1"}); err == nil {
		t.Fatal("expected an error for a non-2xx webhook response")
	}
}

func TestPostWebhookReportsUnreachableURL(t *testing.T) {
	if err := PostWebhook("http://127.0.0.1:1", Alert{JobID: "job-1"}); err == nil {
		t.Fatal("expected an error for an unreachable webhook URL")
	}
}
