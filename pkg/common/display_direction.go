package common

import "fmt"

// resultColumn is one column of a per-size results table: a size's upload
// leg, its download leg, or the placeholder for a download that failed.
type resultColumn struct {
	Size TestSize
	Dir  Direction
	R    *TestResult // nil when Failed != ""
	// Failed carries DownloadError for a download column that has no
	// figures; the renderer prints "failed" in every cell and a footnote.
	Failed string
}

// directionsFooter is printed under every table that has a Down column, so
// the two figures are never read as halves of one number.
const directionsFooter = "Directions: Up = client to server, Down = server to client, measured sequentially"

// directionColumns expands the per-size map the renderers build into ordered
// columns: for each present size (Small, Medium, Large) the upload column,
// then the download column when r.Download != nil, or a failed column when
// r.DownloadError != "". headers[i] labels cols[i] (the leading "Metric"
// header is the renderer's). When no size has a download leg the labels are
// exactly the one-way ones ("Large (10485760B)"), so --one-way output is
// unchanged; otherwise "Large Up (10485760B)" / "Large Down (262128B)", each
// with its own leg's RequestSize. Words rather than arrows, so the label
// survives any terminal.
func directionColumns(resultsBySize map[TestSize]TestResult) (headers []string, cols []resultColumn, anyDown bool) {
	for _, size := range []TestSize{SmallTest, MediumTest, LargeTest} {
		r, ok := resultsBySize[size]
		if ok && (r.Download != nil || r.DownloadError != "") {
			anyDown = true
		}
	}
	for _, size := range []TestSize{SmallTest, MediumTest, LargeTest} {
		r, ok := resultsBySize[size]
		if !ok {
			continue
		}
		up := r
		if !anyDown {
			headers = append(headers, fmt.Sprintf("%s (%dB)", sizeLabel(size), up.RequestSize))
			cols = append(cols, resultColumn{Size: size, Dir: DirectionUpload, R: &up})
			continue
		}
		headers = append(headers, fmt.Sprintf("%s Up (%dB)", sizeLabel(size), up.RequestSize))
		cols = append(cols, resultColumn{Size: size, Dir: DirectionUpload, R: &up})
		switch {
		case r.Download != nil:
			down := *r.Download
			headers = append(headers, fmt.Sprintf("%s Down (%dB)", sizeLabel(size), down.RequestSize))
			cols = append(cols, resultColumn{Size: size, Dir: DirectionDownload, R: &down})
		case r.DownloadError != "":
			headers = append(headers, fmt.Sprintf("%s Down", sizeLabel(size)))
			cols = append(cols, resultColumn{Size: size, Dir: DirectionDownload, Failed: r.DownloadError})
		}
	}
	return headers, cols, anyDown
}

// transferredBytes is what a column moved: BytesSent for an upload column,
// BytesReceived for a download column (each leg is measured by its receiver,
// and the client is the receiver of the download).
func transferredBytes(c resultColumn) int64 {
	if c.R == nil {
		return 0
	}
	if c.Dir == DirectionDownload {
		return c.R.BytesReceived
	}
	return c.R.BytesSent
}

// failedCell fills every row of a download column that produced no figures,
// so the table never shows a dash that could be read as "zero".
const failedCell = "failed"

// columnCells renders one table row across cols: format is applied to each
// column's result, and a failed download column gets failedCell.
func columnCells(cols []resultColumn, format func(c resultColumn) string) []string {
	data := make([]string, 0, len(cols))
	for _, c := range cols {
		if c.R == nil {
			data = append(data, failedCell)
			continue
		}
		data = append(data, format(c))
	}
	return data
}

// anyColumn reports whether pred holds for any column that has figures.
func anyColumn(cols []resultColumn, pred func(r TestResult) bool) bool {
	for _, c := range cols {
		if c.R != nil && pred(*c.R) {
			return true
		}
	}
	return false
}

// printDirectionNotes prints what belongs under a results table: a warning
// per leg whose packet capture may have limited it (any table), then, for
// a table with download columns, one footnote per failed download naming
// the size and the error and the footer that says which way each column
// measured.
func printDirectionNotes(cols []resultColumn, anyDown bool) {
	for _, line := range capturePressureLines(cols, anyDown) {
		fmt.Println(line)
	}
	for _, c := range cols {
		if c.Failed != "" {
			fmt.Printf("%s download: failed (%s)\n", sizeLabel(c.Size), c.Failed)
		}
	}
	if anyDown {
		fmt.Println(directionsFooter)
	}
}

// directionWord is the short label of a leg as it appears in headers,
// progress lines and TUI rows: "Up", "Down", or "" for an unlabelled result.
func directionWord(d Direction) string {
	switch d {
	case DirectionUpload:
		return "Up"
	case DirectionDownload:
		return "Down"
	case "":
		return ""
	}
	return string(d)
}

// splitDirections separates a result group into the per-size upload map the
// enhanced blocks have always consumed, a per-size map of the download legs
// that produced figures, and the DownloadError of each size whose download
// failed. A one-way run yields an empty down and an empty failed; a run
// whose every download failed yields an empty down but a full failed, which
// is how the enhanced view tells the two apart.
func splitDirections(results []TestResult) (up, down map[TestSize]TestResult, failed map[TestSize]string) {
	up = make(map[TestSize]TestResult, len(results))
	down = make(map[TestSize]TestResult)
	failed = make(map[TestSize]string)
	for _, r := range results {
		up[r.Size] = r
		switch {
		case r.Download != nil:
			down[r.Size] = *r.Download
		case r.DownloadError != "":
			failed[r.Size] = r.DownloadError
		}
	}
	return up, down, failed
}

// printDownloadFailures follows the DOWNLOAD blocks of the enhanced view
// with one line per size whose download failed: those fixed blocks render
// "-" for such a size, which on its own reads as "not measured".
func printDownloadFailures(failed map[TestSize]string) {
	for _, size := range []TestSize{SmallTest, MediumTest, LargeTest} {
		if msg, ok := failed[size]; ok {
			fmt.Printf("%s download: failed (%s); its DOWNLOAD cells above read -\n", sizeLabel(size), msg)
		}
	}
}

// sizeLabel is the table label of a test size.
func sizeLabel(size TestSize) string {
	switch size {
	case SmallTest:
		return "Small"
	case MediumTest:
		return "Medium"
	case LargeTest:
		return "Large"
	}
	return string(size)
}

// capturePressureLines are the warnings under a results table, one per
// column and capture (client's, server's) that may have limited the leg:
// "! Large Down: Packet capture may be limiting throughput: ...".
func capturePressureLines(cols []resultColumn, anyDown bool) []string {
	var lines []string
	for _, c := range cols {
		if c.R == nil {
			continue
		}
		label := sizeLabel(c.Size)
		if anyDown {
			label += " " + directionWord(c.Dir)
		}
		for _, p := range c.R.CapturePressure {
			lines = append(lines, fmt.Sprintf("! %s: %s", label, p.Note))
		}
	}
	return lines
}
