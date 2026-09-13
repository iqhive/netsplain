package trend

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCSVStoreSkipsInvalidQuoting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trends.csv")
	store, err := NewCSVStore(path)
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{Timestamp: time.Now(), JobID: "job", Success: true}
	if err := store.Append(rec); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("malformed\"csv,row\n")
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}

	rec.Error = "quoted \"error\"\nsecond line"
	if err := store.Append(rec); err != nil {
		t.Fatal(err)
	}
	records, err := store.Query("job", 0)
	if err != nil || len(records) != 2 {
		t.Fatalf("bad quoting hid valid records: count=%d err=%v", len(records), err)
	}
	if records[1].Error != rec.Error {
		t.Fatalf("valid multiline field damaged: %q", records[1].Error)
	}
}
