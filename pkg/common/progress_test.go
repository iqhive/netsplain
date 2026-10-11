package common

import (
	"bytes"
	"math"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

// barGlyphs are every glyph RenderProgressBar may emit.
const barGlyphs = "█▏▎▍▌▋▊▉░"

// barEighths decodes a rendered bar back into filled eighths of a cell.
func barEighths(t *testing.T, bar string) int {
	t.Helper()
	n := 0
	for _, r := range bar {
		switch r {
		case '█':
			n += 8
		case '░':
		default:
			i := strings.IndexRune(barGlyphs, r)
			if i < 0 {
				t.Fatalf("unexpected glyph %q in bar %q", r, bar)
			}

			n += i / len("█")
		}
	}
	return n
}

// barCells counts the bar glyphs in a rendered progress line.
func barCells(line string) int {
	n := 0
	for _, r := range line {
		if strings.ContainsRune(barGlyphs, r) {
			n++
		}
	}
	return n
}

// Every bar is exactly as wide as asked, whatever the percentage, and is
// made of full cells, at most one partial cell, then the empty track.
func TestRenderProgressBarWidth(t *testing.T) {
	percents := []float64{
		math.NaN(), math.Inf(1), math.Inf(-1), -1e308, -50, -0.0001, 0, 0.0001, 0.5, 1,
		12.5, 33.333, 49.99, 50, 50.01, 66.6667, 87.5, 99, 99.99, 99.9999999, 100,
		100.0001, 150, 1e308,
	}
	widths := []int{1, 2, 3, 7, 8, 9, 10, 13, 40, 77, 100, 200}
	for _, w := range widths {
		for _, p := range percents {
			bar := RenderProgressBar(p, w)
			if got := utf8.RuneCountInString(bar); got != w {
				t.Errorf("RenderProgressBar(%v, %d) is %d cells wide, want %d: %q", p, w, got, w, bar)
			}
			trimmed := strings.TrimLeft(bar, "█")
			trimmed = strings.TrimRight(trimmed, "░")
			if utf8.RuneCountInString(trimmed) > 1 || (trimmed != "" && !strings.Contains("▏▎▍▌▋▊▉", trimmed)) {
				t.Errorf("RenderProgressBar(%v, %d) = %q: want full cells, one partial, then track", p, w, bar)
			}
		}
	}
	for _, w := range []int{0, -1, -100} {
		if bar := RenderProgressBar(50, w); bar != "" {
			t.Errorf("RenderProgressBar(50, %d) = %q, want empty", w, bar)
		}
	}
}

// The partial cell resolves eighths of a cell with the left-block glyphs.
func TestRenderProgressBarPartialGlyphs(t *testing.T) {
	oneCell := []string{"░", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"}
	for k, want := range oneCell {
		if got := RenderProgressBar(float64(k)*12.5, 1); got != want {
			t.Errorf("RenderProgressBar(%v, 1) = %q, want %q", float64(k)*12.5, got, want)
		}
	}
	cases := []struct {
		percent float64
		width   int
		want    string
	}{
		{50, 4, "██░░"},
		{56.25, 4, "██▎░"},
		{10, 10, "█░░░░░░░░░"},
		{99.99, 10, "█████████▉"},
		{100, 10, "██████████"},
		{0, 3, "░░░"},
		{1, 8, "░░░░░░░░"},
		{2, 8, "▏░░░░░░░"},
	}
	for _, c := range cases {
		if got := RenderProgressBar(c.percent, c.width); got != c.want {
			t.Errorf("RenderProgressBar(%v, %d) = %q, want %q", c.percent, c.width, got, c.want)
		}
	}
}

// Fill never decreases as the percentage rises, and the bar is full only
// at 100%.
func TestRenderProgressBarMonotonic(t *testing.T) {
	for _, w := range []int{1, 7, 10, 40, 97} {
		prev := 0
		for i := 0; i <= 10000; i++ {
			p := float64(i) / 100
			n := barEighths(t, RenderProgressBar(p, w))
			if n < prev {
				t.Fatalf("width %d: fill dropped from %d to %d eighths at %v%%", w, prev, n, p)
			}
			if p < 100 && n == w*8 {
				t.Fatalf("width %d: bar full at %v%%", w, p)
			}
			prev = n
		}
		if prev != w*8 {
			t.Fatalf("width %d: bar at 100%% has %d eighths, want %d", w, prev, w*8)
		}
	}
}

// Garbage percentages render a valid bar instead of panicking.
func TestRenderProgressBarNonFinite(t *testing.T) {
	for _, p := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -5} {
		if got := RenderProgressBar(p, 6); got != strings.Repeat("░", 6) {
			t.Errorf("RenderProgressBar(%v, 6) = %q, want an empty track", p, got)
		}
	}
	for _, p := range []float64{100.5, 150, 1e308} {
		if got := RenderProgressBar(p, 6); got != strings.Repeat("█", 6) {
			t.Errorf("RenderProgressBar(%v, 6) = %q, want a full bar", p, got)
		}
	}
}

// representativeReports covers every shape of report the line renders,
// including garbage that must not panic or overflow.
func representativeReports() map[string]TestProgress {
	return map[string]TestProgress{
		"tcp up":         {TestType: TCPTest, TestSize: LargeTest, Direction: DirectionUpload, Status: "running", Progress: 42, ElapsedTime: 4.2, CurrentRate: 940.1, BytesSent: 493_000_000},
		"tcp down":       {TestType: TCPTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "running", Progress: 50, ElapsedTime: 5, CurrentRate: 940.1, BytesReceived: 1288490188},
		"tcp gbps":       {TestType: TCPFastOpenTest, TestSize: MediumTest, Status: "running", Progress: 73.4, ElapsedTime: 7.34, CurrentRate: 94100, BytesSent: 86_000_000_000},
		"tls tbps":       {TestType: TLSFastOpenTest, TestSize: LargeTest, Status: "running", Progress: 12, ElapsedTime: 1.2, CurrentRate: 3.2e6, BytesSent: math.MaxInt64},
		"udp up":         {TestType: UDPTest, TestSize: SmallTest, Direction: DirectionUpload, Status: "running", Progress: 37.3, ElapsedTime: 3.73, CurrentRate: 99.8, BytesSent: 46_000_000, PacketsSent: 33000},
		"udp down loss":  {TestType: UDPTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "running", Progress: 37.3, ElapsedTime: 3.73, CurrentRate: 99.8, BytesReceived: 46_000_000, PacketsReceived: 33000, LossPct: 12.34},
		"udp pkts only":  {TestType: UDPTest, TestSize: SmallTest, Direction: DirectionDownload, Progress: 10, PacketsReceived: 1234567890, LossPct: 100},
		"quic":           {TestType: QUICTest, TestSize: LargeTest, Status: "running", Progress: 99.99, ElapsedTime: 9.999, CurrentRate: 0.4, BytesSent: 512},
		"connecting":     {TestType: TCPTest, TestSize: LargeTest, Direction: DirectionUpload, Status: "connecting"},
		"connecting t":   {TestType: TCPTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "connecting", ElapsedTime: 1.5},
		"finishing":      {TestType: TCPTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "finishing", Progress: 99.2, ElapsedTime: 10.04, CurrentRate: 940.1, BytesReceived: 1288490188},
		"failed":         {TestType: MTUTest, Status: "failed", Progress: 100, ElapsedTime: 2},
		"bufferbloat":    {TestType: BufferbloatTest, Status: "downlink", Progress: 45, ElapsedTime: 4.5, CurrentRate: 85.2, BytesSent: 48_000_000, LossPct: 0.1},
		"dns":            {TestType: DNSTest, Status: "running", Progress: 30, ElapsedTime: 0.3, PacketsSent: 30},
		"empty":          {},
		"nan":            {TestType: TCPTest, TestSize: LargeTest, Progress: math.NaN(), ElapsedTime: math.NaN(), CurrentRate: math.NaN(), LossPct: math.NaN()},
		"inf":            {TestType: UDPTest, TestSize: LargeTest, Progress: math.Inf(1), ElapsedTime: math.Inf(1), CurrentRate: math.Inf(1), LossPct: math.Inf(1)},
		"negative":       {TestType: UDPTest, TestSize: LargeTest, Progress: -20, ElapsedTime: -3, CurrentRate: -1, BytesSent: -5, LossPct: -1},
		"over 100":       {TestType: QUICTest, TestSize: LargeTest, Progress: 1e9, ElapsedTime: 1e300, CurrentRate: 1e300, BytesSent: 1},
		"long phase":     {TestType: BufferbloatTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "some-unexpectedly-long-phase-name", Progress: 5},
		"huge elapsed":   {TestType: TCPTest, TestSize: LargeTest, Status: "running", Progress: 0.5, ElapsedTime: 86399.9, BytesSent: 1},
		"tiny progress":  {TestType: UDPTest, TestSize: LargeTest, Status: "running", Progress: 1e-12, ElapsedTime: 1e-12},
		"starting":       {TestType: DNSTest, Status: "starting"},
		"mixed-case tag": {TestType: TCPTest, TestSize: LargeTest, Status: "Finishing", Progress: 100},
	}
}

// A line that wraps breaks the "\r" redraw, so no report at any width
// may exceed it, and the line never carries control characters.
func TestFormatProgressLineFitsWidth(t *testing.T) {
	for name, p := range representativeReports() {
		for w := -2; w <= 200; w++ {
			line := formatProgressLine(p, w)
			if n := utf8.RuneCountInString(line); n > max(w, 0) {
				t.Fatalf("%s: line is %d cells at width %d: %q", name, n, w, line)
			}
			if strings.ContainsAny(line, "\r\n\033") {
				t.Fatalf("%s: line carries a control character: %q", name, line)
			}
			if w >= 20 && !strings.HasPrefix(line, "[") {
				t.Errorf("%s: width %d lost its label: %q", name, w, line)
			}
			if w >= 30 && line != strings.TrimRight(line, " ") {
				t.Errorf("%s: width %d has trailing padding: %q", name, w, line)
			}
		}
	}
}

// Under pressure the optional fields go in a fixed order (bytes, time,
// loss, rate), a dropped field never returns at a narrower width, and
// while any field is shown the bar keeps its minimum width.
func TestFormatProgressLineDropOrder(t *testing.T) {
	p := TestProgress{TestType: UDPTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "running",
		Progress: 37.3, ElapsedTime: 3.73, CurrentRate: 99.8, BytesReceived: 46_000_000, PacketsReceived: 33000, LossPct: 0.25}
	fields := []struct{ name, marker string }{
		{"data", "| recv 43.87 MB"},
		{"time", "| 3.7s/10s"},
		{"loss", "| loss=0.25%"},
		{"rate", "| 99.8 Mbps"},
	}

	var dropped []string
	present := map[string]bool{"data": true, "time": true, "loss": true, "rate": true}
	for w := 200; w >= 10; w-- {
		line := formatProgressLine(p, w)
		anyField := false
		for _, f := range fields {
			has := strings.Contains(line, f.marker)
			anyField = anyField || has
			switch {
			case has && !present[f.name]:
				t.Fatalf("%s reappeared at width %d: %q", f.name, w, line)
			case !has && present[f.name]:
				present[f.name] = false
				dropped = append(dropped, f.name)
			}
		}
		if anyField && barCells(line) < minProgressBarWidth {
			t.Errorf("width %d keeps fields beside a %d-cell bar: %q", w, barCells(line), line)
		}
	}
	if got, want := strings.Join(dropped, ","), "data,time,loss,rate"; got != want {
		t.Errorf("fields dropped in order %s, want %s", got, want)
	}

	wide := formatProgressLine(p, 99)
	for _, f := range fields {
		if !strings.Contains(wide, f.marker) {
			t.Errorf("width 99 dropped %s: %q", f.name, wide)
		}
	}
	if barCells(wide) < minProgressBarWidth {
		t.Errorf("width 99 bar too narrow: %q", wide)
	}

	narrow := formatProgressLine(p, 22)
	if narrow != "[UDP LARGE DOWN] 37.3%" {
		t.Errorf("width 22 = %q, want the full label and percentage", narrow)
	}
	if got := formatProgressLine(p, 20); got != "[UDP LARGE DO] 37.3%" {
		t.Errorf("width 20 = %q, want a truncated label", got)
	}
}

// timeField matches the time segment of a progress line.
var timeField = regexp.MustCompile(`\| [0-9.]+s`)

// The time reads elapsed/total once the total can be derived from a
// time-based progress, rounded so it cannot jitter between redraws. At
// 100% it cannot be: Progress is clamped there while elapsed runs on, so
// one report alone shows elapsed only (progressDisplay supplies the leg's
// total; see TestProgressDisplayKeepsLegTotal).
func TestFormatProgressLineTime(t *testing.T) {
	cases := []struct {
		name string
		p    TestProgress
		want string // "" means no time field at all
		not  string
	}{
		{"derived", TestProgress{TestType: TCPTest, Progress: 42, ElapsedTime: 4.2}, "| 4.2s/10s", ""},
		{"jitter low", TestProgress{TestType: TCPTest, Progress: 42.1, ElapsedTime: 4.2}, "| 4.2s/10s", ""},
		{"jitter high", TestProgress{TestType: TCPTest, Progress: 41.9, ElapsedTime: 4.21}, "| 4.2s/10s", ""},
		{"long test", TestProgress{TestType: UDPTest, Progress: 25, ElapsedTime: 75}, "| 75.0s/300s", ""},
		{"finishing over", TestProgress{TestType: QUICTest, Status: "finishing", Progress: 100, ElapsedTime: 10.04}, "| 10.0s", "/"},
		{"finishing early", TestProgress{TestType: TCPTest, Status: "finishing", Progress: 97.5, ElapsedTime: 9.75}, "| 9.8s", "/"},
		{"clamped overrun", TestProgress{TestType: TCPTest, Status: "running", Progress: 100, ElapsedTime: 10.6}, "| 10.6s", "/"},
		{"too early", TestProgress{TestType: TCPTest, Progress: 0.5, ElapsedTime: 0.25}, "| 0.2s", "/"},
		{"count based", TestProgress{TestType: DNSTest, Progress: 50, ElapsedTime: 3}, "| 3.0s", "/"},
		{"no elapsed", TestProgress{TestType: TCPTest, Progress: 50}, "", "s/"},
		{"negative", TestProgress{TestType: TCPTest, Progress: 50, ElapsedTime: -1}, "", "s/"},
	}
	for _, c := range cases {
		line := formatProgressLine(c.p, 200)
		if c.want != "" && !strings.Contains(line, c.want) {
			t.Errorf("%s: %q missing %q", c.name, line, c.want)
		}
		if c.want == "" && timeField.MatchString(line) {
			t.Errorf("%s: unexpected time field: %q", c.name, line)
		}
		if c.not != "" && strings.Contains(line, c.not) {
			t.Errorf("%s: %q must not contain %q", c.name, line, c.not)
		}
	}
}

// The rate scales its unit and never shows a carried "1000.0".
func TestFormatProgressRate(t *testing.T) {
	cases := []struct {
		mbps float64
		want string
	}{
		{0.001, "1 Kbps"},
		{0.512, "512 Kbps"},
		{0.9994, "999 Kbps"},
		{0.9995, "1.0 Mbps"},
		{9.4, "9.4 Mbps"},
		{940.1, "940.1 Mbps"},
		{999.94, "999.9 Mbps"},
		{999.95, "1.00 Gbps"},
		{9410, "9.41 Gbps"},
		{99994, "99.99 Gbps"},
		{99995, "100.0 Gbps"},
		{400000, "400.0 Gbps"},
		{999950, "1.00 Tbps"},
		{3.2e6, "3.20 Tbps"},
	}
	for _, c := range cases {
		if got := formatProgressRate(c.mbps); got != c.want {
			t.Errorf("formatProgressRate(%v) = %q, want %q", c.mbps, got, c.want)
		}
	}
}

// The percentage is truncated like the bar, so it reads 100% only when done.
func TestFormatProgressPercent(t *testing.T) {
	cases := []struct {
		pct  float64
		want string
	}{
		{0, "0.0%"},
		{9.95, "9.9%"},
		{2.9 / 10 * 100, "29.0%"},
		{50, "50.0%"},
		{99.99, "99.9%"},
		{99.9999999999, "99.9%"},
		{100, "100%"},
	}
	for _, c := range cases {
		if got := formatProgressPercent(c.pct); got != c.want {
			t.Errorf("formatProgressPercent(%v) = %q, want %q", c.pct, got, c.want)
		}
	}
}

// Connecting reads as connecting, not as a stalled 0.0% bar; finishing
// shows the full bar; failure and test phases are named.
func TestFormatProgressLineStatus(t *testing.T) {
	connecting := formatProgressLine(TestProgress{TestType: TCPTest, TestSize: LargeTest, Direction: DirectionUpload, Status: "connecting"}, 78)
	if connecting != "[TCP LARGE UP] connecting..." {
		t.Errorf("connecting = %q", connecting)
	}
	starting := formatProgressLine(TestProgress{TestType: DNSTest, Status: "starting", ElapsedTime: 0.5}, 78)
	if starting != "[DNS] starting... | 0.5s" {
		t.Errorf("starting = %q", starting)
	}

	finishing := formatProgressLine(TestProgress{TestType: TCPTest, TestSize: LargeTest, Status: "finishing", Progress: 97.5, ElapsedTime: 10, CurrentRate: 940.1}, 78)
	mustContainAll(t, finishing, "[TCP LARGE]  100% █", "| 940.1 Mbps")
	mustContainNone(t, finishing, "░", "97.5")

	failed := formatProgressLine(TestProgress{TestType: MTUTest, Status: "failed", Progress: 100, ElapsedTime: 2}, 78)
	if failed != "[MTU] failed | 2.0s" {
		t.Errorf("failed = %q", failed)
	}

	phase := formatProgressLine(TestProgress{TestType: BufferbloatTest, Status: "uplink", Progress: 45, ElapsedTime: 4.5}, 78)
	mustContainAll(t, phase, "[BUFFERBLOAT UPLINK] 45.0% ", "| 4.5s/10s")
	mustContainNone(t, phase, "[BUFFERBLOAT ]")
}

// Across one leg the bar keeps its width and the figures their columns
// as the values grow, so the line does not shuffle on every redraw. That
// includes the frames after the leg reaches 100% (the clients clamp
// Progress while elapsed runs on) and its finishing report, which keep
// the leg's total rather than deriving a wrong one from the clamped value.
func TestFormatProgressLineStableLayout(t *testing.T) {
	var d progressDisplay
	var buf bytes.Buffer
	var barWidth, sepCol int
	for i := 1; i <= 110; i++ {
		elapsed := float64(i) / 10
		p := TestProgress{TestType: TCPTest, TestSize: LargeTest, Direction: DirectionDownload, Status: "running",
			Progress: math.Min(elapsed*10, 100), ElapsedTime: elapsed,
			CurrentRate:   []float64{8.2, 94.1, 940.1, 9410}[i%4],
			BytesReceived: int64(i) * int64(i) * 1_234_567,
		}
		if i == 110 {
			p.Status = "finishing"
		}
		d.print(&buf, p, 100)
		line := d.line
		col := utf8.RuneCountInString(line[:strings.Index(line, "|")])
		if i == 1 {
			barWidth, sepCol = barCells(line), col
			continue
		}
		if barCells(line) != barWidth || col != sepCol {
			t.Fatalf("report %d moved the layout (bar %d->%d, first field %d->%d): %q", i, barWidth, barCells(line), sepCol, col, line)
		}
		if i >= 10 && !strings.Contains(line, "s/10s") {
			t.Fatalf("report %d lost the leg's 10s total: %q", i, line)
		}
	}
}

// A report at 100% cannot derive the leg's total, so the display draws it
// with the total the leg's earlier reports implied, never one derived from
// the clamped Progress ("10.6s/11s"). The total belongs to one leg: another
// label, a fresh "connecting" or a cleared line starts without one.
func TestProgressDisplayKeepsLegTotal(t *testing.T) {
	up := TestProgress{TestType: TCPTest, TestSize: LargeTest, Direction: DirectionUpload, Status: "running"}
	at := func(status string, pct, elapsed float64) TestProgress {
		p := up
		p.Status, p.Progress, p.ElapsedTime = status, pct, elapsed
		return p
	}
	var d progressDisplay
	var buf bytes.Buffer
	steps := []struct {
		name string
		p    TestProgress
		want string
		not  string
	}{
		{"running", at("running", 42, 4.2), "| 4.2s/10s", ""},
		{"overrun", at("running", 100, 10.6), "| 10.6s/10s", "/11s"},
		{"further", at("running", 100, 12.5), "| 12.5s/10s", "/13s"},
		{"finishing", at("finishing", 100, 10.6), "| 10.6s/10s", "/11s"},

		{"reconnect", at("connecting", 0, 0), "connecting...", ""},
		{"no total yet", at("finishing", 100, 6), "| 6.0s", "/"},

		{"plateau run", at("running", 30, 3), "| 3.0s/10s", ""},
		{"plateau end", at("finishing", 100, 6), "| 6.0s/10s", "/6s"},
	}
	for _, s := range steps {
		d.print(&buf, s.p, 100)
		mustContainAll(t, d.line, s.want)
		if s.not != "" {
			mustContainNone(t, d.line, s.not)
		}
	}

	down := at("running", 100, 10.6)
	down.Direction = DirectionDownload
	d.print(&buf, down, 100)
	mustContainAll(t, d.line, "[TCP LARGE DOWN]", "| 10.6s")
	mustContainNone(t, d.line, "s/")

	d.print(&buf, at("running", 50, 5), 100)
	d.clear(&buf)
	d.print(&buf, at("finishing", 100, 10.6), 100)
	mustContainNone(t, d.line, "s/")

	d.print(&buf, TestProgress{TestType: DNSTest, Status: "running", Progress: 50, ElapsedTime: 3}, 100)
	d.print(&buf, TestProgress{TestType: DNSTest, Status: "running", Progress: 100, ElapsedTime: 6}, 100)
	mustContainAll(t, d.line, "| 6.0s")
	mustContainNone(t, d.line, "s/")
}

// The display draws whole lines, skips identical redraws, and erases only
// a line it actually drew.
func TestProgressDisplayDrawAndClear(t *testing.T) {
	var d progressDisplay
	var buf bytes.Buffer

	d.clear(&buf)
	if buf.Len() != 0 {
		t.Fatalf("clear with nothing drawn wrote %q", buf.String())
	}

	d.draw(&buf, "[TCP] 10.0% ██")
	if want := progressRedraw("[TCP] 10.0% ██", 14, 0); buf.String() != want {
		t.Fatalf("first draw wrote %q, want %q", buf.String(), want)
	}
	buf.Reset()
	d.draw(&buf, "[TCP] 10.0% ██")
	if buf.Len() != 0 {
		t.Fatalf("identical redraw wrote %q", buf.String())
	}
	d.draw(&buf, "[TCP] 9%")
	if want := progressRedraw("[TCP] 9%", 8, 14); buf.String() != want {
		t.Fatalf("redraw wrote %q, want %q", buf.String(), want)
	}
	buf.Reset()

	d.clear(&buf)
	if want := progressClear(8); buf.String() != want {
		t.Fatalf("clear wrote %q, want %q", buf.String(), want)
	}
	buf.Reset()
	d.clear(&buf)
	if buf.Len() != 0 {
		t.Fatalf("second clear wrote %q", buf.String())
	}

	d.draw(&buf, "[TCP] 9%")
	if buf.Len() == 0 {
		t.Fatal("draw after clear was skipped")
	}
}

// lockedWriter records each Write separately and flags overlapping calls.
type lockedWriter struct {
	mu      sync.Mutex
	writes  []string
	busy    bool
	overlap bool
}

func (w *lockedWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	if w.busy {
		w.overlap = true
	}
	w.busy = true
	w.writes = append(w.writes, string(b))
	w.mu.Unlock()

	runtime.Gosched()

	w.mu.Lock()
	w.busy = false
	w.mu.Unlock()
	return len(b), nil
}

// Concurrent reporters never interleave: every write is one complete
// redraw or clear sequence, and writes never overlap.
func TestProgressDisplayConcurrent(t *testing.T) {
	var d progressDisplay
	w := &lockedWriter{}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				line := formatProgressLine(TestProgress{TestType: TCPTest, TestSize: LargeTest, Progress: float64(i) / 2, ElapsedTime: float64(g)}, 77)
				d.draw(w, line)
				if i%50 == 0 {
					d.clear(w)
				}
			}
		}(g)
	}
	wg.Wait()

	if w.overlap {
		t.Fatal("two writes overlapped")
	}
	for _, s := range w.writes {
		if !strings.HasPrefix(s, "\r") {
			t.Fatalf("write is not a whole redraw or clear: %q", s)
		}
		if strings.Count(s, "[TCP LARGE]") > 1 {
			t.Fatalf("one write carries two lines: %q", s)
		}
	}
	if len(w.writes) == 0 {
		t.Fatal("nothing was drawn")
	}
}

// The line drawn for a terminal N cells wide is at most N-1 cells, so it
// never fills the last column (which wraps the cursor on the Windows
// console and breaks the "\r" redraw). The report has no optional fields,
// so the bar stretches to fill whatever width the line is formatted for:
// a line formatted for the full terminal width would be N cells.
func TestProgressPrintReservesLastColumn(t *testing.T) {
	p := TestProgress{TestType: TCPTest, Status: "running", Progress: 50}
	filled := 0
	for n := 2; n <= 200; n++ {
		var d progressDisplay
		var buf bytes.Buffer
		d.print(&buf, p, n)
		cells := utf8.RuneCountInString(d.line)
		if cells > n-1 {
			t.Fatalf("terminal width %d: drew a %d-cell line: %q", n, cells, d.line)
		}
		if cells == n-1 {
			filled++
		}
	}

	if filled < 20 {
		t.Fatalf("the line reached width-1 at only %d terminal widths", filled)
	}
}

// The MP-QUIC test's reports read "[MP-QUIC LARGE UP]" / "[MP-QUIC LARGE
// DOWN]" (not the wire name "mp_quic") and, like QUIC, are time-based, so
// the line derives the leg's total.
func TestFormatProgressLineMPQUIC(t *testing.T) {
	up := formatProgressLine(TestProgress{TestType: MPQUICTest, TestSize: LargeTest, Direction: DirectionUpload, Progress: 42, ElapsedTime: 4.2, CurrentRate: 780}, 200)
	if !strings.HasPrefix(up, "[MP-QUIC LARGE UP]") || !strings.Contains(up, "| 4.2s/10s") {
		t.Errorf("upload line: %q", up)
	}
	down := formatProgressLine(TestProgress{TestType: MPQUICTest, TestSize: LargeTest, Direction: DirectionDownload, Progress: 10, ElapsedTime: 1}, 200)
	if !strings.HasPrefix(down, "[MP-QUIC LARGE DOWN]") {
		t.Errorf("download line: %q", down)
	}
	if strings.Contains(up+down, "MP_QUIC") {
		t.Errorf("wire name leaked into the label: %q / %q", up, down)
	}
	if !progressIsTimeBased(MPQUICTest) {
		t.Error("MP-QUIC progress must be time-based")
	}
}
