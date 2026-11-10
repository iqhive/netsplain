package api

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/trend"
)

func TestScheduleRejectsIntervalOverflow(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("int cannot overflow a duration in seconds on this architecture")
	}
	maxSeconds := int64(math.MaxInt64) / int64(time.Second)
	cfg := scheduledJobConfig{TestType: common.TCPTest, ServerAddr: "127.0.0.1", IntervalSeconds: int(maxSeconds + 1)}
	if err := validateScheduledJobConfig(cfg); err == nil {
		t.Fatal("interval that overflows time.Duration accepted; scheduler would panic")
	}
	cfg.IntervalSeconds = int(maxSeconds)
	if err := validateScheduledJobConfig(cfg); err != nil {
		t.Fatalf("largest representable interval rejected: %v", err)
	}
}

func TestScheduleConcurrentSavesRemainValidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs.json")
	a := NewAPI(nil)
	a.jobsFilePath = path
	a.jobs = map[string]*scheduledJob{
		"job": {cfg: scheduledJobConfig{ID: "job", TestType: common.TCPTest, ServerAddr: "127.0.0.1", IntervalSeconds: 3600}},
	}
	if err := a.persistJobsLocked(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errors := make(chan error, 3)
	finished := make(chan struct{})
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				if err := a.persistJobsLocked(); err != nil {
					errors <- err
					return
				}
			}
		}()
	}
	go func() { wg.Wait(); close(finished) }()
	var invalid []byte
	for {
		body, err := os.ReadFile(path)
		if fileInUse(err) {
			continue
		}
		if err != nil {
			wg.Wait()
			t.Fatal(err)
		}
		if !json.Valid(body) {
			invalid = body
			wg.Wait()
			break
		}
		select {
		case <-finished:
			goto done
		default:
		}

		time.Sleep(time.Millisecond)
	}
done:
	close(errors)
	for err := range errors {
		t.Errorf("save failed: %v", err)
	}
	if invalid != nil {
		t.Errorf("concurrent reader saw a truncated schedule file: %q", invalid)
	}
}

func TestScheduleRestoreDoesNotRewriteDefinitions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jobs.json")
	cfgs := []scheduledJobConfig{
		{ID: "valid", TestType: common.TCPTest, ServerAddr: "127.0.0.1", IntervalSeconds: 3600},
		{ID: "unsupported", TestType: common.QUICTest, ServerAddr: "127.0.0.1", IntervalSeconds: 3600},
	}
	body, err := json.Marshal(cfgs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := trend.NewCSVStore(filepath.Join(dir, "trends.csv"))
	if err != nil {
		t.Fatal(err)
	}
	a := NewAPI(nil)
	release, _ := a.tryAcquireTestSlot()
	defer release()
	if err := a.SetTrendStore(store, path); err != nil {
		t.Fatal(err)
	}
	defer a.deleteScheduledJob("valid")
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("restoring schedules rewrote the source and discarded definitions: %s", got)
	}
	if jobs := a.listScheduledJobs(); len(jobs) != 1 || jobs[0].ID != "valid" {
		t.Fatalf("valid schedule not restored: %+v", jobs)
	}
}
