package analyze_test

import (
	"encoding/json"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResolveIndexWindow(t *testing.T) {
	dir := t.TempDir()
	start := time.Unix(1600000000, 0)
	index := pcap.RingIndex{Version: 1, Set: "sample", Started: start}
	for i, name := range []string{"sample_000001.pcap", "sample_000002.pcap"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
		at := start.Add(time.Duration(i) * time.Minute)
		index.Segments = append(index.Segments, pcap.IndexSegment{File: name, Seq: i + 1, FirstPacket: at, LastPacket: at})
	}
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sample.index.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	inputs, err := analyze.ResolveInputs(path, start.Add(time.Minute), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 1 || len(inputs[0].Files) != 1 || filepath.Base(inputs[0].Files[0].Path) != "sample_000002.pcap" {
		t.Fatalf("window selected %+v", inputs)
	}
}
