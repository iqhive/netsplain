// Package anomaly compares measurement results with configured baselines.
package anomaly

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/iqhive/netsplain/pkg/trend"
)

// Metric names anomaly detection watches, matching trend.Record's fields.
// The unprefixed names are the upload leg (client to server); the
// download_* names are the server-to-client leg of a bidirectional run and
// are only ever scored against records that measured one.
const (
	MetricMeanThroughput     = "mean_throughput_mbps"
	MetricPacketLoss         = "packet_loss_percent"
	MetricMeanJitter         = "mean_jitter_ms"
	MetricMeanLatency        = "mean_latency_ms"
	MetricDownMeanThroughput = "download_mean_throughput_mbps"
	MetricDownPacketLoss     = "download_packet_loss_percent"
	MetricDownMeanJitter     = "download_mean_jitter_ms"
	MetricDownMeanLatency    = "download_mean_latency_ms"
)

var metricExtractors = map[string]func(trend.Record) float64{
	MetricMeanThroughput:     func(r trend.Record) float64 { return r.MeanThroughput },
	MetricPacketLoss:         func(r trend.Record) float64 { return r.PacketLoss },
	MetricMeanJitter:         func(r trend.Record) float64 { return r.MeanJitter },
	MetricMeanLatency:        func(r trend.Record) float64 { return r.MeanLatency },
	MetricDownMeanThroughput: func(r trend.Record) float64 { return r.DownMeanThroughput },
	MetricDownPacketLoss:     func(r trend.Record) float64 { return r.DownPacketLoss },
	MetricDownMeanJitter:     func(r trend.Record) float64 { return r.DownMeanJitter },
	MetricDownMeanLatency:    func(r trend.Record) float64 { return r.DownMeanLatency },
}

// downloadMetrics are the metrics that only exist on a record that measured
// the download leg.
var downloadMetrics = map[string]bool{
	MetricDownMeanThroughput: true,
	MetricDownPacketLoss:     true,
	MetricDownMeanJitter:     true,
	MetricDownMeanLatency:    true,
}

// scorable reports whether r carries a real value for metric: a failed run
// has nothing to score, and a one-way run (or one whose download leg
// failed) has no download figures, so its zero Down* fields must not be
// mistaken for measurements. Filtering here, rather than at the caller,
// keeps one-way history from dragging a download baseline toward zero.
func scorable(metric string, r trend.Record) bool {
	if !r.Success {
		return false
	}
	return !downloadMetrics[metric] || r.HasDownload
}

// MinBaselineSamples is the fewest successful historical runs a metric
// needs before a new value can be judged anomalous against it; below this,
// there is not enough information yet to call anything abnormal.
const MinBaselineSamples = 5

// negligibleStdDev treats rounding-scale deviations as zero so Z-scores
// do not amplify floating-point noise in an otherwise constant metric.
const negligibleStdDev = 1e-9

// Baseline is one metric's learned normal range: the mean and standard
// deviation over a window of a job's past successful runs.
type Baseline struct {
	Metric  string  `json:"metric"`
	Mean    float64 `json:"mean"`
	StdDev  float64 `json:"std_dev"`
	Samples int     `json:"samples"`
}

// computeBaseline computes metric's population mean and standard deviation
// over history's scorable runs (a failed run has no throughput/loss/etc.
// to speak of, and a one-way run has no download figures, so both are
// excluded rather than counted as zero, which would otherwise pull the
// baseline toward zero every time the target flaked or the job changed
// direction settings).
func computeBaseline(metric string, history []trend.Record) Baseline {
	extract := metricExtractors[metric]
	var sum float64
	n := 0
	for _, r := range history {
		if !scorable(metric, r) {
			continue
		}
		sum += extract(r)
		n++
	}
	if n == 0 {
		return Baseline{Metric: metric}
	}
	mean := sum / float64(n)
	var sumSq float64
	for _, r := range history {
		if !scorable(metric, r) {
			continue
		}
		d := extract(r) - mean
		sumSq += d * d
	}
	return Baseline{Metric: metric, Mean: mean, StdDev: math.Sqrt(sumSq / float64(n)), Samples: n}
}

// Finding is one metric whose latest value deviated from its Baseline by at
// least the configured threshold, expressed as a Z-score (standard
// deviations from the mean).
type Finding struct {
	Metric   string   `json:"metric"`
	Value    float64  `json:"value"`
	Baseline Baseline `json:"baseline"`
	ZScore   float64  `json:"z_score"`
}

func Detect(history []trend.Record, latest trend.Record, thresholdStdDevs float64) []Finding {
	if !latest.Success {
		return nil
	}
	var findings []Finding
	for metric, extract := range metricExtractors {
		if !scorable(metric, latest) {
			continue
		}
		baseline := computeBaseline(metric, history)
		if baseline.Samples < MinBaselineSamples || baseline.StdDev < negligibleStdDev {
			continue
		}
		value := extract(latest)
		z := math.Abs(value-baseline.Mean) / baseline.StdDev
		if z >= thresholdStdDevs {
			findings = append(findings, Finding{Metric: metric, Value: value, Baseline: baseline, ZScore: z})
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Metric < findings[j].Metric })
	return findings
}

// Alert is the JSON body POSTed to a job's webhook when Detect returns at
// least one Finding.
type Alert struct {
	JobID      string    `json:"job_id"`
	TestType   string    `json:"test_type"`
	ServerAddr string    `json:"server_addr"`
	Timestamp  time.Time `json:"timestamp"`
	Findings   []Finding `json:"findings"`
}

// webhookTimeout bounds one alert delivery attempt, so a slow or
// unreachable webhook endpoint cannot back up scheduled test runs behind
// it.
const webhookTimeout = 5 * time.Second

// PostWebhook sends alert as a JSON POST to url. Any 2xx response is
// success; anything else, including a network error, is reported so the
// caller can log it (delivery is best-effort: a webhook outage must not
// stop the scheduled job it would have alerted on).
func PostWebhook(url string, alert Alert) error {
	body, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal alert: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("post webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %s returned status %d", url, resp.StatusCode)
	}
	return nil
}
