package trend

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestFromResultSuccess(t *testing.T) {
	result := &common.TestResult{
		Type:           common.TCPTest,
		Size:           common.LargeTest,
		MeanThroughput: 942.5,
		MinThroughput:  900,
		MaxThroughput:  950,
		PacketLoss:     0.1,
		MeanJitter:     0.5,
		MeanLatency:    12.3,
	}
	rec := FromResult("job-1", "127.0.0.1", result, nil)
	if !rec.Success || rec.Error != "" {
		t.Fatalf("expected success with no error, got %+v", rec)
	}
	if rec.TestType != common.TCPTest || rec.TestSize != common.LargeTest {
		t.Fatalf("type/size not copied: %+v", rec)
	}
	if rec.MeanThroughput != 942.5 || rec.PacketLoss != 0.1 {
		t.Fatalf("metrics not copied: %+v", rec)
	}
}

// A bidirectional result carries its download leg into the Down* fields
// under HasDownload; a one-way result, or one whose download leg failed,
// leaves HasDownload false so its zero Down* fields are never read as
// measurements. Neither path blends the two legs.
func TestFromResultDownloadLeg(t *testing.T) {
	up := &common.TestResult{
		Type: common.TCPTest, Size: common.LargeTest, Direction: common.DirectionUpload,
		MeanThroughput: 943, MinThroughput: 941.2, MaxThroughput: 945.7,
		PacketLoss: 0.3, PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 1,
		MeanJitter: 1.3, MeanLatency: 12.3,
		Download: &common.TestResult{
			Type: common.TCPTest, Size: common.LargeTest, Direction: common.DirectionDownload,
			MeanThroughput: 940.1, MinThroughput: 936.8, MaxThroughput: 942.3,
			PacketLoss: 0.7, PacketsLost: 6, PacketsReordered: 2, PayloadCorrupted: 1,
			MeanJitter: 1.7, MeanLatency: 12.7,
		},
	}
	rec := FromResult("job-1", "127.0.0.1", up, nil)
	if !rec.HasDownload {
		t.Fatalf("HasDownload must be set when the result has a download leg: %+v", rec)
	}
	if rec.MeanThroughput != 943 || rec.MinThroughput != 941.2 || rec.MaxThroughput != 945.7 ||
		rec.PacketLoss != 0.3 || rec.MeanJitter != 1.3 || rec.MeanLatency != 12.3 {
		t.Fatalf("upload fields must come from the top-level result only: %+v", rec)
	}
	if rec.PacketsLost != 3 || rec.PacketsReordered != 1 || rec.PayloadCorrupted != 1 {
		t.Fatalf("upload packet buckets must come from the top-level result: %+v", rec)
	}
	if rec.DownMeanThroughput != 940.1 || rec.DownMinThroughput != 936.8 || rec.DownMaxThroughput != 942.3 ||
		rec.DownPacketLoss != 0.7 || rec.DownMeanJitter != 1.7 || rec.DownMeanLatency != 12.7 {
		t.Fatalf("download fields must come from Download only: %+v", rec)
	}
	if rec.DownPacketsLost != 6 || rec.DownPacketsReordered != 2 || rec.DownPayloadCorrupted != 1 {
		t.Fatalf("download packet buckets must come from Download only: %+v", rec)
	}

	oneWay := *up
	oneWay.Download = nil
	rec = FromResult("job-1", "127.0.0.1", &oneWay, nil)
	if rec.HasDownload || rec.DownMeanThroughput != 0 || rec.DownMeanLatency != 0 {
		t.Fatalf("a one-way result must not claim a download leg: %+v", rec)
	}

	failedDown := oneWay
	failedDown.DownloadError = "download: no data within 25s"
	rec = FromResult("job-1", "127.0.0.1", &failedDown, nil)
	if rec.HasDownload {
		t.Fatalf("a failed download leg must not claim download figures: %+v", rec)
	}
	if rec.MeanThroughput != 943 {
		t.Fatalf("the upload figures stay valid when only the download failed: %+v", rec)
	}
}

func TestFromResultFailure(t *testing.T) {
	rec := FromResult("job-1", "127.0.0.1", nil, errors.New("connection refused"))
	if rec.Success {
		t.Fatal("a failed run must not be marked successful")
	}
	if rec.Error != "connection refused" {
		t.Fatalf("got error %q, want %q", rec.Error, "connection refused")
	}
}

func TestCSVStoreAppendAndQueryRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}

	want := []Record{
		FromResult("job-a", "10.0.0.1", &common.TestResult{Type: common.TCPTest, Size: common.SmallTest, MeanThroughput: 100}, nil),
		FromResult("job-a", "10.0.0.1", &common.TestResult{Type: common.TCPTest, Size: common.SmallTest, MeanThroughput: 200}, nil),
		FromResult("job-b", "10.0.0.2", nil, errors.New("timeout")),
	}
	for _, rec := range want {
		if err := store.Append(rec); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	all, err := store.Query("", 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d records, want 3", len(all))
	}

	jobA, err := store.Query("job-a", 0)
	if err != nil {
		t.Fatalf("Query job-a: %v", err)
	}
	if len(jobA) != 2 {
		t.Fatalf("got %d records for job-a, want 2", len(jobA))
	}
	if jobA[0].MeanThroughput != 100 || jobA[1].MeanThroughput != 200 {
		t.Fatalf("job-a records out of order or wrong: %+v", jobA)
	}

	jobB, err := store.Query("job-b", 0)
	if err != nil {
		t.Fatalf("Query job-b: %v", err)
	}
	if len(jobB) != 1 || jobB[0].Success || jobB[0].Error != "timeout" {
		t.Fatalf("job-b record wrong: %+v", jobB)
	}
}

// The Down* columns survive a write and read back, and the header names
// them so the file stays self-describing for spreadsheet readers.
func TestCSVStoreRoundTripsDownloadColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}

	want := FromResult("job-bidir", "10.0.0.1", &common.TestResult{
		Type: common.UDPTest, Size: common.MediumTest,
		MeanThroughput: 50.5, MinThroughput: 49, MaxThroughput: 52, PacketLoss: 0.25, MeanJitter: 0.4, MeanLatency: 3,
		Download: &common.TestResult{
			MeanThroughput: 48.25, MinThroughput: 47, MaxThroughput: 49.5, PacketLoss: 1.5, MeanJitter: 0.9, MeanLatency: 4.5,
		},
	}, nil)
	oneWay := FromResult("job-oneway", "10.0.0.2", &common.TestResult{Type: common.TCPTest, Size: common.SmallTest, MeanThroughput: 100}, nil)
	for _, rec := range []Record{want, oneWay} {
		if err := store.Append(rec); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	got, err := store.Query("job-bidir", 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	g := got[0]
	if !g.HasDownload {
		t.Fatalf("HasDownload lost in the round trip: %+v", g)
	}
	if g.DownMeanThroughput != want.DownMeanThroughput || g.DownMinThroughput != want.DownMinThroughput ||
		g.DownMaxThroughput != want.DownMaxThroughput || g.DownPacketLoss != want.DownPacketLoss ||
		g.DownMeanJitter != want.DownMeanJitter || g.DownMeanLatency != want.DownMeanLatency {
		t.Fatalf("download columns changed in the round trip:\n got %+v\nwant %+v", g, want)
	}
	if g.MeanThroughput != want.MeanThroughput || g.PacketLoss != want.PacketLoss || !g.Timestamp.Equal(want.Timestamp) {
		t.Fatalf("upload columns changed in the round trip:\n got %+v\nwant %+v", g, want)
	}

	got, err = store.Query("job-oneway", 0)
	if err != nil || len(got) != 1 {
		t.Fatalf("Query one-way: %v, %d records", err, len(got))
	}
	if got[0].HasDownload || got[0].DownMeanThroughput != 0 {
		t.Fatalf("a one-way row must read back without a download leg: %+v", got[0])
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	header := strings.SplitN(string(raw), "\n", 2)[0]
	for _, col := range []string{"has_download", "down_mean_throughput_mbps", "down_min_throughput_mbps", "down_max_throughput_mbps", "down_packet_loss_percent", "down_mean_jitter_ms", "down_mean_latency_ms"} {
		if !strings.Contains(header, col) {
			t.Errorf("header %q lacks column %q", header, col)
		}
	}
	if n := len(strings.Split(header, ",")); n != len(csvColumns) {
		t.Fatalf("header has %d columns, want %d", n, len(csvColumns))
	}
}

// The three disjoint UDP packet buckets survive a write and read back on
// both legs: the upload buckets on a bidirectional record and the download
// buckets on its download leg, with the values staying on their own leg.
func TestCSVStoreRoundTripsPacketBuckets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}

	want := FromResult("job-bidir", "10.0.0.1", &common.TestResult{
		Type: common.UDPTest, Size: common.MediumTest,
		MeanThroughput: 50.5, PacketLoss: 4,
		PacketsLost: 3, PacketsReordered: 1, PayloadCorrupted: 2,
		Download: &common.TestResult{
			MeanThroughput: 48.25, PacketLoss: 8,
			PacketsLost: 6, PacketsReordered: 1, PayloadCorrupted: 1,
		},
	}, nil)
	if err := store.Append(want); err != nil {
		t.Fatalf("Append: %v", err)
	}

	got, err := store.Query("job-bidir", 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d records, want 1", len(got))
	}
	g := got[0]
	if g.PacketsLost != 3 || g.PacketsReordered != 1 || g.PayloadCorrupted != 2 {
		t.Fatalf("upload packet buckets changed in the round trip:\n got %+v\nwant %+v", g, want)
	}
	if g.DownPacketsLost != 6 || g.DownPacketsReordered != 1 || g.DownPayloadCorrupted != 1 {
		t.Fatalf("download packet buckets changed in the round trip:\n got %+v\nwant %+v", g, want)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	header := strings.SplitN(string(raw), "\n", 2)[0]
	for _, col := range []string{"packets_lost", "packets_reordered", "payload_corrupted_packets", "down_packets_lost", "down_packets_reordered", "down_payload_corrupted_packets"} {
		if !strings.Contains(header, col) {
			t.Errorf("header %q lacks column %q", header, col)
		}
	}
	if n := len(strings.Split(header, ",")); n != len(csvColumns) {
		t.Fatalf("header has %d columns, want %d", n, len(csvColumns))
	}
}

// Unsupported CSV widths are malformed input. Skip their rows without
// assigning values to fields in a supported schema.
func TestCSVStoreRejectsUnsupportedWidthFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	if _, err := NewCSVStore(path); err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}

	incompleteHeader := "timestamp,job_id,test_type,test_size,server_addr," +
		"mean_throughput_mbps,min_throughput_mbps,max_throughput_mbps," +
		"packet_loss_percent,mean_jitter_ms,mean_latency_ms,success,error," +
		"has_download,down_mean_throughput_mbps,down_min_throughput_mbps," +
		"down_max_throughput_mbps,down_packet_loss_percent,down_mean_jitter_ms,down_mean_latency_ms"
	incompleteRow := "2026-01-01T00:00:00Z,job,tcp,small,h,10,9,11,0.1,0.5,12,true,,false,0,0,0,0,0,0"
	if n := len(strings.Split(incompleteRow, ",")); n != 20 {
		t.Fatalf("test row has %d columns, want the 20-column incomplete row", n)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := f.WriteString(incompleteHeader + "\n" + incompleteRow + "\n"); err != nil {
		t.Fatalf("write malformed store: %v", err)
	}
	f.Close()

	store := &CSVStore{path: path}
	recs, err := store.Query("", 0)
	if err != nil {
		t.Fatalf("Query on a malformed file must not error, got: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("unsupported-width rows must be skipped, got %+v", recs)
	}
}

// Unsupported CSV widths are malformed input. Skip their rows without
// assigning values to fields in a supported schema.
func TestCSVStoreSkipsUnsupportedWidthRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}
	if err := store.Append(FromResult("job", "h", &common.TestResult{MeanThroughput: 42}, nil)); err != nil {
		t.Fatalf("Append: %v", err)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	incompleteRow := "2026-01-01T00:00:00Z,job,tcp,small,h,10,9,11,0.1,0.5,12,true,\n"
	if len(strings.Split(strings.TrimSuffix(incompleteRow, "\n"), ",")) != 13 {
		t.Fatal("test row is not in the 13-column incomplete row")
	}
	if _, err := f.WriteString(incompleteRow); err != nil {
		t.Fatalf("write malformed row: %v", err)
	}
	f.Close()

	recs, err := store.Query("", 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(recs) != 1 || recs[0].MeanThroughput != 42 {
		t.Fatalf("got %+v, want only the current-format record", recs)
	}
}

func TestCSVStoreQueryRespectsLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}
	for i := 0; i < 5; i++ {
		if err := store.Append(FromResult("job", "h", &common.TestResult{MeanThroughput: float64(i)}, nil)); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	recent, err := store.Query("", 2)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(recent) != 2 {
		t.Fatalf("got %d records, want 2", len(recent))
	}

	if recent[0].MeanThroughput != 3 || recent[1].MeanThroughput != 4 {
		t.Fatalf("wrong tail kept: %+v", recent)
	}
}

func TestCSVStoreQueryOnMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.csv")
	store := &CSVStore{path: path}
	recs, err := store.Query("", 0)
	if err != nil {
		t.Fatalf("Query on a missing file must not error, got: %v", err)
	}
	if recs != nil {
		t.Fatalf("expected no records, got %+v", recs)
	}
}

func TestNewCSVStoreRejectsEmptyPath(t *testing.T) {
	if _, err := NewCSVStore(""); err == nil {
		t.Fatal("an empty path must be rejected")
	}
}

func TestCSVStoreSkipsMalformedRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}
	if err := store.Append(FromResult("job", "h", &common.TestResult{MeanThroughput: 42}, nil)); err != nil {
		t.Fatalf("Append: %v", err)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := f.WriteString("not,enough,columns\n"); err != nil {
		t.Fatalf("write malformed row: %v", err)
	}
	f.Close()

	if err := store.Append(FromResult("job", "h", &common.TestResult{MeanThroughput: 99}, nil)); err != nil {
		t.Fatalf("Append after malformed row: %v", err)
	}

	recs, err := store.Query("", 0)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2 (malformed row skipped): %+v", len(recs), recs)
	}
}
