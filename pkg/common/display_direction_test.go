package common

import (
	"reflect"
	"testing"
)

// One-way tables use one column per size in Small/Medium/Large order.
func TestDirectionColumnsOneWayLabelsUnchanged(t *testing.T) {
	bySize := map[TestSize]TestResult{
		LargeTest: {Size: LargeTest, RequestSize: 10485760, BytesSent: 5},
		SmallTest: {Size: SmallTest, RequestSize: 1024, BytesSent: 7},
	}
	headers, cols, anyDown := directionColumns(bySize)
	if anyDown {
		t.Fatal("anyDown reported for a one-way run")
	}
	if want := []string{"Small (1024B)", "Large (10485760B)"}; !reflect.DeepEqual(headers, want) {
		t.Fatalf("headers = %q, want %q", headers, want)
	}
	if len(cols) != 2 || cols[0].Size != SmallTest || cols[1].Size != LargeTest {
		t.Fatalf("cols = %+v", cols)
	}
	for _, c := range cols {
		if c.Dir != DirectionUpload || c.R == nil || c.Failed != "" {
			t.Fatalf("one-way column = %+v", c)
		}
	}
	if transferredBytes(cols[0]) != 7 || transferredBytes(cols[1]) != 5 {
		t.Fatal("upload columns must report BytesSent")
	}
	if h, c, _ := directionColumns(nil); len(h) != 0 || len(c) != 0 {
		t.Fatal("an empty map must yield no columns")
	}
}

// With a download leg present every size gets an Up column and, per size,
// a Down column carrying the download object or a failed placeholder; each
// column's header shows its own leg's RequestSize.
func TestDirectionColumnsUpDownAndFailed(t *testing.T) {
	down := &TestResult{Size: LargeTest, Direction: DirectionDownload, RequestSize: 262128, BytesReceived: 99, BytesSent: 100, MeanThroughput: 940.1}
	bySize := map[TestSize]TestResult{
		SmallTest:  {Size: SmallTest, RequestSize: 1024, BytesSent: 1, MeanThroughput: 1},
		MediumTest: {Size: MediumTest, RequestSize: 65536, BytesSent: 2, DownloadError: "download: no data within 25s"},
		LargeTest:  {Size: LargeTest, Direction: DirectionUpload, RequestSize: 10485760, BytesSent: 3, MeanThroughput: 943, Download: down},
	}
	headers, cols, anyDown := directionColumns(bySize)
	if !anyDown {
		t.Fatal("anyDown not reported")
	}
	want := []string{"Small Up (1024B)", "Medium Up (65536B)", "Medium Down", "Large Up (10485760B)", "Large Down (262128B)"}
	if !reflect.DeepEqual(headers, want) {
		t.Fatalf("headers = %q, want %q", headers, want)
	}
	if len(cols) != len(headers) {
		t.Fatalf("%d cols for %d headers", len(cols), len(headers))
	}

	if cols[0].Dir != DirectionUpload || cols[0].R.BytesSent != 1 {
		t.Fatalf("small col = %+v", cols[0])
	}

	if cols[2].Dir != DirectionDownload || cols[2].R != nil || cols[2].Failed != "download: no data within 25s" || cols[2].Size != MediumTest {
		t.Fatalf("failed col = %+v", cols[2])
	}
	if transferredBytes(cols[2]) != 0 {
		t.Fatal("a failed column moved nothing")
	}

	if cols[4].Dir != DirectionDownload || cols[4].R == nil || cols[4].R.MeanThroughput != 940.1 || cols[3].R.MeanThroughput != 943 {
		t.Fatalf("large cols = %+v / %+v", cols[3], cols[4])
	}
	if transferredBytes(cols[3]) != 3 || transferredBytes(cols[4]) != 99 {
		t.Fatalf("transferred = %d/%d, want BytesSent 3 up and BytesReceived 99 down", transferredBytes(cols[3]), transferredBytes(cols[4]))
	}

	cols[4].R.MeanThroughput = 0
	if down.MeanThroughput != 940.1 {
		t.Fatal("directionColumns aliased the caller's Download object")
	}
}
