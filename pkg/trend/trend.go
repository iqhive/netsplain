// Package trend persists and queries scheduled measurement records.
package trend

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
)

// Record is one scheduled job's run, flattened to the metrics that matter
// across every test type: a job that switches between TCP and UDP still
// produces comparable rows.
type Record struct {
	Timestamp      time.Time
	JobID          string
	TestType       common.TestType
	TestSize       common.TestSize
	ServerAddr     string
	MeanThroughput float64 // Mbps, upload leg (client to server)
	MinThroughput  float64 // Mbps
	MaxThroughput  float64 // Mbps
	PacketLoss     float64 // percent
	// PacketsLost, PacketsReordered and PayloadCorrupted are the upload
	// leg's disjoint partition of anomalous UDP packets (see
	// common.TestResult); all three are zero for a non-UDP run.
	PacketsLost      float64
	PacketsReordered float64
	PayloadCorrupted float64
	MeanJitter       float64 // ms
	MeanLatency      float64 // ms
	Success          bool
	Error            string

	// HasDownload is true when the run also measured the server-to-client
	// leg; the Down* fields are only meaningful then. A one-way run (or a
	// run whose download leg failed) leaves them zero, and a zero must not
	// be read as "0 Mbps", so consumers key off HasDownload rather than the
	// values. The two legs are never combined into one figure.
	HasDownload        bool
	DownMeanThroughput float64 // Mbps, download leg (server to client)
	DownMinThroughput  float64 // Mbps
	DownMaxThroughput  float64 // Mbps
	DownPacketLoss     float64 // percent
	// DownPacketsLost, DownPacketsReordered and DownPayloadCorrupted are the
	// download leg's disjoint UDP packet buckets; like the other Down*
	// fields they are only meaningful when HasDownload is true.
	DownPacketsLost      float64
	DownPacketsReordered float64
	DownPayloadCorrupted float64
	DownMeanJitter       float64 // ms
	DownMeanLatency      float64 // ms

	// CongestionUp and CongestionDown record the upload client's and download
	// server's sender algorithms (cubic, bbr, mixed, or empty when unknown).
	// CongestionDown is meaningful only when HasDownload is true.
	// Scheduled jobs support TCP and UDP, so no MP-QUIC column is required.
	CongestionUp   string
	CongestionDown string
}

// FromResult builds a Record from a completed test result. Call it even on
// failure, with result nil and err set, so a scheduled job's failures show
// up in the trend as clearly as its successes do.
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
		if cc := result.CongestionControl; cc != nil {
			rec.CongestionUp = cc.Algorithm
		}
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
			if cc := d.CongestionControl; cc != nil {
				rec.CongestionDown = cc.Algorithm
			}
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

// csvColumnsV1 defines the supported base CSV schema without congestion
// columns. Schema extensions append columns to preserve field positions.
// Rows with an unsupported column count are rejected.
var csvColumnsV1 = []string{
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

// csvColumns appends optional congestion columns to csvColumnsV1.
// Readers distinguish supported layouts by column count. The first Append
// to a V1 file atomically rewrites it with the current header and padded
// rows. If rewriting is unsafe, the append retains the V1 layout and omits
// optional values for that row. V1-only readers skip the wider rows.
var csvColumns = append(slices.Clone(csvColumnsV1), "cc_up", "cc_down")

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

	row := recordToRow(rec)

	if header, err := readHeader(s.path); err == nil && slices.Equal(header, csvColumnsV1) {
		switch uerr := s.upgradeV1File(); {
		case uerr != nil:
			iqlog.Warnf("Trend store %s keeps its old column layout, so this run's congestion control columns are not recorded: %v", s.path, uerr)
			row = row[:len(csvColumnsV1)]

		default:
			iqlog.Infof("Trend store %s upgraded from %d to %d columns (congestion control added)", s.path, len(csvColumnsV1), len(csvColumns))
		}
	}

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
	if err := w.Write(row); err != nil {
		return err
	}
	w.Flush()
	return w.Error()
}

// readHeader returns the first record of the CSV file at path.
func readHeader(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	return r.Read()
}

// upgradeV1File rewrites a store file that has the csvColumnsV1 header to
// the current layout (see csvColumns for why a rewrite): the current
// header, every V1 row padded with empty cells for the optional columns (read
// back as unknown), and every other row, readable or not, kept with the
// same fields (re-encoded by encoding/csv, so quoting and line endings
// inside quoted fields may change, but not the values).
// It refuses, leaving the file untouched, when a row is not even valid CSV
// (it could not be written back unchanged) or when the file changes while
// it is being copied (another process appending). The caller holds s.mu.
func (s *CSVStore) upgradeV1File() error {
	target, err := filepath.EvalSymlinks(s.path)
	if err != nil {
		return err
	}
	src, err := os.Open(target)
	if err != nil {
		return err
	}

	defer src.Close()
	before, err := src.Stat()
	if err != nil {
		return err
	}
	r := csv.NewReader(src)
	r.FieldsPerRecord = -1
	if _, err := r.Read(); err != nil {
		return fmt.Errorf("reading the header: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(target), filepath.Base(target)+".upgrade-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(before.Mode().Perm()); err != nil {
		return err
	}
	w := csv.NewWriter(tmp)
	if err := w.Write(csvColumns); err != nil {
		return err
	}
	pad := make([]string, len(csvColumns)-len(csvColumnsV1))
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("a row could not be copied unchanged: %w", err)
		}
		if len(row) == len(csvColumnsV1) {
			row = append(row, pad...)
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	_ = src.Close()
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	switch after, err := os.Stat(target); {
	case err != nil:
		return err

	case after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || !os.SameFile(before, after):
		return errors.New("the file changed while it was being upgraded")
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	done = true
	return nil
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
		r.CongestionUp,
		r.CongestionDown,
	}
}

// Field offsets into a csvColumns row. The float windows are contiguous
// runs of columns parsed together by rowToRecord; the bounds are kept as
// explicit constants because csvColumns order and these offsets must be
// changed together or the reader silently mis-attributes values.
const (
	rowTimestamp  = 0
	rowJobID      = 1
	rowTestType   = 2
	rowTestSize   = 3
	rowServerAddr = 4
	// mean_throughput_mbps .. mean_latency_ms (packet_loss_percent followed
	// by the three UDP packet buckets, then jitter and latency).
	rowUpFloatStart = 5
	rowUpFloatCount = 9
	rowSuccess      = rowUpFloatStart + rowUpFloatCount
	rowError        = rowSuccess + 1
	rowHasDownload  = rowError + 1
	// down_mean_throughput_mbps .. down_mean_latency_ms, the same layout as
	// the upload leg's float window.
	rowDownFloatStart = rowHasDownload + 1
	rowDownFloatCount = rowUpFloatCount
	// The columns added after csvColumnsV1.
	rowCongestionUp   = rowDownFloatStart + rowDownFloatCount
	rowCongestionDown = rowCongestionUp + 1
)

// rowToRecord parses a current row, a csvColumnsV1 row (its newer fields
// left zero: unknown), or a row from a newer netsplain that appended more
// columns (ignored). Any other width is malformed.
func rowToRecord(row []string) (Record, error) {
	if len(row) != len(csvColumnsV1) && len(row) < len(csvColumns) {
		return Record{}, fmt.Errorf("expected %d or %d columns, got %d", len(csvColumnsV1), len(csvColumns), len(row))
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
	var ccUp, ccDown string
	if len(row) >= len(csvColumns) {
		ccUp, ccDown = row[rowCongestionUp], row[rowCongestionDown]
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
		CongestionUp:         ccUp,
		CongestionDown:       ccDown,
	}, nil
}
