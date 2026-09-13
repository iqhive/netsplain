// Package trend persists and queries scheduled measurement records.
package trend

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

type Record struct {
	Timestamp      time.Time
	JobID          string
	TestType       common.TestType
	TestSize       common.TestSize
	ServerAddr     string
	MeanThroughput float64
	MinThroughput  float64
	MaxThroughput  float64
	PacketLoss     float64

	PacketsLost      float64
	PacketsReordered float64
	PayloadCorrupted float64
	MeanJitter       float64
	MeanLatency      float64
	Success          bool
	Error            string

	HasDownload        bool
	DownMeanThroughput float64
	DownMinThroughput  float64
	DownMaxThroughput  float64
	DownPacketLoss     float64

	DownPacketsLost      float64
	DownPacketsReordered float64
	DownPayloadCorrupted float64
	DownMeanJitter       float64
	DownMeanLatency      float64
}

func FromResult(jobID, serverAddr string, result *common.TestResult, runErr error) Record {
	rec := Record{
		Timestamp:  time.Now(),
		JobID:      jobID,
		ServerAddr: serverAddr,
		Success:    runErr == nil,
	}
	if runErr != nil {
		rec.Error = runErr.Error()
	}
	if result != nil {
		rec.TestType = result.Type
		rec.TestSize = result.Size
		rec.MeanThroughput = result.MeanThroughput
		rec.MinThroughput = result.MinThroughput
		rec.MaxThroughput = result.MaxThroughput
		rec.PacketLoss = result.PacketLoss
		rec.PacketsLost = float64(result.PacketsLost)
		rec.PacketsReordered = float64(result.PacketsReordered)
		rec.PayloadCorrupted = float64(result.PayloadCorrupted)
		rec.MeanJitter = result.MeanJitter
		rec.MeanLatency = result.MeanLatency
		if d := result.Download; d != nil {
			rec.HasDownload = true
			rec.DownMeanThroughput = d.MeanThroughput
			rec.DownMinThroughput = d.MinThroughput
			rec.DownMaxThroughput = d.MaxThroughput
			rec.DownPacketLoss = d.PacketLoss
			rec.DownPacketsLost = float64(d.PacketsLost)
			rec.DownPacketsReordered = float64(d.PacketsReordered)
			rec.DownPayloadCorrupted = float64(d.PayloadCorrupted)
			rec.DownMeanJitter = d.MeanJitter
			rec.DownMeanLatency = d.MeanLatency
		}
	}
	return rec
}

// Store persists Records and answers queries against them. Implementations
// must be safe for concurrent use: a scheduler runs each job on its own
// goroutine, and a query can arrive from an HTTP handler at any time.
type Store interface {
	Append(Record) error
	// Query returns the most recent records, oldest first, for jobID (all
	// jobs when jobID is empty), at most limit of them (all when limit<=0).
	Query(jobID string, limit int) ([]Record, error)
}

var csvColumns = []string{
	"timestamp", "job_id", "test_type", "test_size", "server_addr",
	"mean_throughput_mbps", "min_throughput_mbps", "max_throughput_mbps",
	"packet_loss_percent", "packets_lost", "packets_reordered", "payload_corrupted_packets",
	"mean_jitter_ms", "mean_latency_ms",
	"success", "error",
	"has_download",
	"down_mean_throughput_mbps", "down_min_throughput_mbps", "down_max_throughput_mbps",
	"down_packet_loss_percent", "down_packets_lost", "down_packets_reordered", "down_payload_corrupted_packets",
	"down_mean_jitter_ms", "down_mean_latency_ms",
}

// CSVStore appends one row per Record to a CSV file, creating it with a
// header if it does not already exist. A plain append-only file, rather
// than a database, keeps the format inspectable with any spreadsheet tool
// and needs no new dependency to read or write.
type CSVStore struct {
	mu   sync.Mutex
	path string
}

// NewCSVStore opens (or creates) the CSV file at path. The file is not held
// open between calls, so it can be inspected, copied or rotated externally
// between runs without netsplain needing to be restarted.
func NewCSVStore(path string) (*CSVStore, error) {
	if path == "" {
		return nil, fmt.Errorf("trend store path must not be empty")
	}
	s := &CSVStore{path: path}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := s.writeHeaderOnly(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *CSVStore) writeHeaderOnly() error {
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("create trend store %s: %w", s.path, err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	if err := w.Write(csvColumns); err != nil {
		return err
	}
	w.Flush()
	return w.Error()
}

func (s *CSVStore) Append(rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("open trend store %s: %w", s.path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}

	w := csv.NewWriter(f)
	if info.Size() == 0 {
		if err := w.Write(csvColumns); err != nil {
			return err
		}
	}
	if err := w.Write(recordToRow(rec)); err != nil {
		return err
	}
	w.Flush()
	return w.Error()
}

func (s *CSVStore) Query(jobID string, limit int) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.Open(s.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open trend store %s: %w", s.path, err)
	}
	defer f.Close()

	r := csv.NewReader(f)

	r.FieldsPerRecord = -1
	switch _, err := r.Read(); {
	case errors.Is(err, io.EOF):
		return nil, nil

	case err != nil:
		return nil, fmt.Errorf("read trend store %s: %w", s.path, err)
	}

	var matched []Record
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var parseErr *csv.ParseError
			if errors.As(err, &parseErr) && (errors.Is(parseErr.Err, csv.ErrBareQuote) || errors.Is(parseErr.Err, csv.ErrQuote) || errors.Is(parseErr.Err, csv.ErrFieldCount)) {
				continue
			}
			return nil, fmt.Errorf("read trend store %s: %w", s.path, err)
		}
		rec, err := rowToRecord(row)
		if err != nil {
			continue
		}
		if jobID != "" && rec.JobID != jobID {
			continue
		}
		matched = append(matched, rec)
	}

	if limit > 0 && len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	return matched, nil
}

func recordToRow(r Record) []string {
	return []string{
		r.Timestamp.UTC().Format(time.RFC3339Nano),
		r.JobID,
		string(r.TestType),
		string(r.TestSize),
		r.ServerAddr,
		strconv.FormatFloat(r.MeanThroughput, 'g', -1, 64),
		strconv.FormatFloat(r.MinThroughput, 'g', -1, 64),
		strconv.FormatFloat(r.MaxThroughput, 'g', -1, 64),
		strconv.FormatFloat(r.PacketLoss, 'g', -1, 64),
		strconv.FormatFloat(r.PacketsLost, 'g', -1, 64),
		strconv.FormatFloat(r.PacketsReordered, 'g', -1, 64),
		strconv.FormatFloat(r.PayloadCorrupted, 'g', -1, 64),
		strconv.FormatFloat(r.MeanJitter, 'g', -1, 64),
		strconv.FormatFloat(r.MeanLatency, 'g', -1, 64),
		strconv.FormatBool(r.Success),
		r.Error,
		strconv.FormatBool(r.HasDownload),
		strconv.FormatFloat(r.DownMeanThroughput, 'g', -1, 64),
		strconv.FormatFloat(r.DownMinThroughput, 'g', -1, 64),
		strconv.FormatFloat(r.DownMaxThroughput, 'g', -1, 64),
		strconv.FormatFloat(r.DownPacketLoss, 'g', -1, 64),
		strconv.FormatFloat(r.DownPacketsLost, 'g', -1, 64),
		strconv.FormatFloat(r.DownPacketsReordered, 'g', -1, 64),
		strconv.FormatFloat(r.DownPayloadCorrupted, 'g', -1, 64),
		strconv.FormatFloat(r.DownMeanJitter, 'g', -1, 64),
		strconv.FormatFloat(r.DownMeanLatency, 'g', -1, 64),
	}
}

const (
	rowTimestamp  = 0
	rowJobID      = 1
	rowTestType   = 2
	rowTestSize   = 3
	rowServerAddr = 4

	rowUpFloatStart = 5
	rowUpFloatCount = 9
	rowSuccess      = rowUpFloatStart + rowUpFloatCount
	rowError        = rowSuccess + 1
	rowHasDownload  = rowError + 1

	rowDownFloatStart = rowHasDownload + 1
	rowDownFloatCount = rowUpFloatCount
)

func rowToRecord(row []string) (Record, error) {
	if len(row) != len(csvColumns) {
		return Record{}, fmt.Errorf("expected %d columns, got %d", len(csvColumns), len(row))
	}
	ts, err := time.Parse(time.RFC3339Nano, row[rowTimestamp])
	if err != nil {
		return Record{}, err
	}
	parseFloats := func(fields []string) ([]float64, error) {
		floats := make([]float64, len(fields))
		for i, s := range fields {
			f, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, err
			}
			floats[i] = f
		}
		return floats, nil
	}
	up, err := parseFloats(row[rowUpFloatStart : rowUpFloatStart+rowUpFloatCount])
	if err != nil {
		return Record{}, err
	}
	success, err := strconv.ParseBool(row[rowSuccess])
	if err != nil {
		return Record{}, err
	}
	hasDownload, err := strconv.ParseBool(row[rowHasDownload])
	if err != nil {
		return Record{}, err
	}
	down, err := parseFloats(row[rowDownFloatStart : rowDownFloatStart+rowDownFloatCount])
	if err != nil {
		return Record{}, err
	}
	return Record{
		Timestamp:            ts,
		JobID:                row[rowJobID],
		TestType:             common.TestType(row[rowTestType]),
		TestSize:             common.TestSize(row[rowTestSize]),
		ServerAddr:           row[rowServerAddr],
		MeanThroughput:       up[0],
		MinThroughput:        up[1],
		MaxThroughput:        up[2],
		PacketLoss:           up[3],
		PacketsLost:          up[4],
		PacketsReordered:     up[5],
		PayloadCorrupted:     up[6],
		MeanJitter:           up[7],
		MeanLatency:          up[8],
		Success:              success,
		Error:                row[rowError],
		HasDownload:          hasDownload,
		DownMeanThroughput:   down[0],
		DownMinThroughput:    down[1],
		DownMaxThroughput:    down[2],
		DownPacketLoss:       down[3],
		DownPacketsLost:      down[4],
		DownPacketsReordered: down[5],
		DownPayloadCorrupted: down[6],
		DownMeanJitter:       down[7],
		DownMeanLatency:      down[8],
	}, nil
}
