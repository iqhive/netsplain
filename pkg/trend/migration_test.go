package trend

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// writeV1Store writes the supported csvColumnsV1 base schema.
func writeV1Store(t *testing.T, path string, recs ...Record) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.Write(csvColumnsV1)
	for _, r := range recs {
		_ = w.Write(recordToRow(r)[:len(csvColumnsV1)])
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func readRows(t *testing.T, path string) [][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return rows
}

func v1Record(job string, mbps float64) Record {
	return Record{
		Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), JobID: job,
		TestType: common.TCPTest, TestSize: common.SmallTest, ServerAddr: "h",
		MeanThroughput: mbps, Success: true,
		HasDownload: true, DownMeanThroughput: mbps / 2,
	}
}

// ccResult is a bidirectional TCP result whose legs' senders reported
// their congestion control.
func ccResult(up, down string) *common.TestResult {
	return &common.TestResult{
		Type: common.TCPTest, Size: common.SmallTest, MeanThroughput: 300,
		CongestionControl: &common.CongestionControl{Algorithm: up},
		Download: &common.TestResult{
			MeanThroughput:    400,
			CongestionControl: &common.CongestionControl{Algorithm: down},
		},
	}
}

func TestFromResultCongestion(t *testing.T) {
	rec := FromResult("job", "h", ccResult("cubic", "bbr"), nil)
	if rec.CongestionUp != "cubic" || rec.CongestionDown != "bbr" {
		t.Fatalf("got cc %q/%q", rec.CongestionUp, rec.CongestionDown)
	}
	plain := FromResult("job", "h", &common.TestResult{Type: common.TCPTest}, nil)
	if plain.CongestionUp != "" || plain.CongestionDown != "" {
		t.Fatalf("a result without the fields must leave them unknown: %+v", plain)
	}
}

func TestCSVStoreRoundTripsCongestion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}
	if err := store.Append(FromResult("job", "h", ccResult("reno", "bbr"), nil)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	recs, err := store.Query("", 0)
	if err != nil || len(recs) != 1 {
		t.Fatalf("Query: %v, %d records", err, len(recs))
	}
	r := recs[0]
	if r.CongestionUp != "reno" || r.CongestionDown != "bbr" || r.MeanThroughput != 300 || r.DownMeanThroughput != 400 {
		t.Fatalf("round trip lost values: %+v", r)
	}
	rows := readRows(t, path)
	if !slices.Equal(rows[0], csvColumns) || len(rows[1]) != len(csvColumns) {
		t.Fatalf("header %v / row width %d, want the current layout", rows[0], len(rows[1]))
	}
}

// Append upgrades a V1 store atomically to the current header, padding
// base rows with empty optional cells and retaining their values.
func TestCSVStoreUpgradesV1File(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trends.csv")
	writeV1Store(t, path, v1Record("a", 100), v1Record("b", 200))
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatalf("NewCSVStore: %v", err)
	}

	recs, err := store.Query("", 0)
	if err != nil || len(recs) != 2 {
		t.Fatalf("an old-format file must load before any append: %v, %+v", err, recs)
	}
	if recs[0].MeanThroughput != 100 || recs[1].DownMeanThroughput != 100 || recs[0].CongestionUp != "" {
		t.Fatalf("old rows misread: %+v", recs)
	}
	if rows := readRows(t, path); !slices.Equal(rows[0], csvColumnsV1) {
		t.Fatal("a query must not rewrite the file")
	}

	if err := store.Append(FromResult("a", "h", ccResult("cubic", "bbr"), nil)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := store.Append(FromResult("a", "h", ccResult("bbr", "cubic"), nil)); err != nil {
		t.Fatalf("second Append: %v", err)
	}

	rows := readRows(t, path)
	if !slices.Equal(rows[0], csvColumns) {
		t.Fatalf("header not upgraded: %v", rows[0])
	}
	if len(rows) != 5 {
		t.Fatalf("got %d lines, want header + 4 rows", len(rows))
	}
	for i, row := range rows {
		if len(row) != len(csvColumns) {
			t.Errorf("line %d has %d columns, want %d", i+1, len(row), len(csvColumns))
		}
	}

	recs, err = store.Query("", 0)
	if err != nil || len(recs) != 4 {
		t.Fatalf("Query after upgrade: %v, %d records", err, len(recs))
	}
	if recs[0].JobID != "a" || recs[0].MeanThroughput != 100 || recs[1].JobID != "b" || recs[1].MeanThroughput != 200 {
		t.Fatalf("old rows changed by the upgrade: %+v", recs[:2])
	}
	if recs[0].CongestionUp != "" || recs[0].CongestionDown != "" {
		t.Fatalf("an upgraded old row must read as unknown: %+v", recs[0])
	}
	if recs[2].CongestionUp != "cubic" || recs[2].CongestionDown != "bbr" || recs[3].CongestionUp != "bbr" {
		t.Fatalf("new rows lost their values: %+v", recs[2:])
	}

	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("the upgrade must keep the file mode: %v, %v", info.Mode(), err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("the upgrade left files behind: %v", entries)
	}
}

// The upgrade preserves unsupported-width rows without interpreting them;
// queries continue to skip their values.
func TestCSVStoreUpgradeKeepsUnreadableRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	writeV1Store(t, path, v1Record("a", 100))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const odd = "not,enough,columns"
	_, _ = f.WriteString(odd + "\n")
	f.Close()

	store := &CSVStore{path: path}
	if err := store.Append(FromResult("a", "h", ccResult("cubic", "bbr"), nil)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	rows := readRows(t, path)
	if !slices.Equal(rows[0], csvColumns) || len(rows) != 4 || strings.Join(rows[2], ",") != odd {
		t.Fatalf("upgrade did not keep the unreadable row: %v", rows)
	}
	recs, err := store.Query("", 0)
	if err != nil || len(recs) != 2 || recs[1].CongestionUp != "cubic" {
		t.Fatalf("Query: %v, %+v", err, recs)
	}
}

// A V1 file the upgrade could not copy unchanged (invalid CSV quoting) is
// left alone: the new row goes in the V1 layout, so the file stays one
// width under its header and every old row is kept.
func TestCSVStoreUpgradeRefusedAppendsV1Row(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	writeV1Store(t, path, v1Record("a", 100))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const broken = `2026-01-01T00:00:00Z,job,"bad"quote`
	_, _ = f.WriteString(broken + "\n")
	f.Close()

	store := &CSVStore{path: path}
	if err := store.Append(FromResult("a", "h", ccResult("cubic", "bbr"), nil)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 4 || lines[0] != strings.Join(csvColumnsV1, ",") || lines[2] != broken {
		t.Fatalf("the file was changed instead of left alone:\n%s", raw)
	}
	if n := len(strings.Split(lines[3], ",")); n != len(csvColumnsV1) {
		t.Fatalf("new row has %d columns, want the file's V1 width %d", n, len(csvColumnsV1))
	}
	recs, err := store.Query("", 0)
	if err != nil || len(recs) != 2 || recs[1].MeanThroughput != 300 || recs[1].CongestionUp != "" {
		t.Fatalf("Query: %v, %+v", err, recs)
	}
}

// The upgrade rewrites the file a symlinked store path points to, keeping
// the link.
func TestCSVStoreUpgradeFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.csv")
	link := filepath.Join(dir, "trends.csv")
	writeV1Store(t, target, v1Record("a", 100))
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	store := &CSVStore{path: link}
	if err := store.Append(FromResult("a", "h", ccResult("cubic", "bbr"), nil)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the store path is no longer a symlink: %v", err)
	}
	if rows := readRows(t, target); !slices.Equal(rows[0], csvColumns) || len(rows) != 3 {
		t.Fatalf("the link's target was not upgraded: %v", rows)
	}
}

// Rows from a newer netsplain that appended further columns still read,
// their extra cells ignored.
func TestRowToRecordIgnoresNewerTrailingColumns(t *testing.T) {
	row := append(recordToRow(FromResult("a", "h", ccResult("cubic", "bbr"), nil)), "future")
	rec, err := rowToRecord(row)
	if err != nil || rec.CongestionUp != "cubic" || rec.CongestionDown != "bbr" {
		t.Fatalf("got %+v, %v", rec, err)
	}
	if _, err := rowToRecord(row[:len(csvColumns)-1]); err == nil {
		t.Fatal("a row between the V1 and current widths must be rejected")
	}
}
