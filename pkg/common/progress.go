package common

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"unicode/utf8"
)

// Progress-line geometry, in terminal cells. Every glyph the line uses
// (ASCII, the block elements and the shade track) is one cell wide, so a
// rune count is a cell count.
const (
	// minProgressBarWidth is the narrowest bar the optional fields are
	// kept for: when the line is short, fields are dropped rather than
	// squeezing the bar below this. With 1/8-cell resolution it still has
	// 64 visible steps.
	minProgressBarWidth = 8
	// tinyProgressBarWidth is how far the bar may shrink once every
	// optional field is gone; below it the bar is dropped before the
	// label is truncated.
	tinyProgressBarWidth = 3
	// maxProgressBarWidth caps the bar on wide terminals, matching the
	// TUI's 40-cell bars; a longer bar adds no precision and pushes the
	// figures away from the label.
	maxProgressBarWidth = 40
	// progressPercentWidth is the right-aligned slot for "99.9%" and
	// "100%", so the bar starts in the same column for the whole leg.
	progressPercentWidth = 5
	// progressValueWidth is the slot for a rate, byte count or packet count
	// ("999.9 Mbps", "1023.99 MB"): a value that grows or shrinks by a
	// digit pads instead of resizing the bar on every report.
	progressValueWidth = 10
	// progressLossWidth is the slot for "loss=99.99%".
	progressLossWidth = 11
	// progressFieldSep leads every optional field.
	progressFieldSep = " | "
)

// progressPartials are the left-block glyphs for a cell 1/8 to 7/8 full.
var progressPartials = [...]string{"", "▏", "▎", "▍", "▌", "▋", "▊", "▉"}

// RenderProgressBar renders percent (0-100) as a bar exactly width
// terminal cells wide: full cells "█", one partial cell at 1/8 resolution
// ("▏" … "▉") and an empty "░" track. percent is clamped to [0,100]; NaN,
// ±Inf and negative values render as an empty track. width <= 0 returns "".
// The CLI progress line and the TUI share it so both draw the same bar.
func RenderProgressBar(percent float64, width int) string {
	if width <= 0 {
		return ""
	}
	switch {
	case math.IsNaN(percent) || math.IsInf(percent, 0) || percent < 0:
		percent = 0

	case percent > 100:
		percent = 100
	}

	eighths := int(percent / 100 * float64(width) * 8)
	full, part := eighths/8, eighths%8
	if full >= width {
		full, part = width, 0
	}
	empty := width - full
	if part > 0 {
		empty--
	}

	var b strings.Builder
	b.Grow(width * len("█"))
	b.WriteString(strings.Repeat("█", full))
	b.WriteString(progressPartials[part])
	b.WriteString(strings.Repeat("░", empty))
	return b.String()
}

// progressDisplay owns the single progress line drawn on stdout. Reports
// can arrive from more than one goroutine (a test's sampler and its
// caller's ClearProgress), so every draw is serialized and written in one
// write; otherwise a "\r" from one could land in the middle of the other's
// line and leave a torn line on screen.
type progressDisplay struct {
	mu    sync.Mutex
	shown bool   // a progress line is on screen and not yet cleared
	line  string // the line on screen, so an identical report is not redrawn
	cells int    // its width, which the Windows redraw blanks with spaces

	// leg is the label of the leg being reported and legTotal the duration
	// last derived for it (0 when none has been). A report at 100% cannot
	// derive the total, because Progress is clamped there while ElapsedTime
	// runs on (a leg that overran its duration, or a finishing report
	// carrying the leg's real data window), so it is drawn with the one
	// remembered from the leg's earlier reports.
	leg      string
	legTotal float64
}

var stdoutProgress progressDisplay

// print formats p for a terminal termWidth cells wide and draws it. The
// line is sized one cell less than the terminal, because a line that
// fills the last column makes the Windows console (and any terminal
// without deferred wrap) move the cursor to the next row, after which
// "\r" redraws there and the old line is left behind.
func (d *progressDisplay) print(w io.Writer, p TestProgress, termWidth int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	stage, phase := classifyProgressStatus(p.Status)

	if leg := progressLabel(p, phase); leg != d.leg || stage == stageWaiting {
		d.leg, d.legTotal = leg, 0
	}
	line, total := formatProgressLineTotal(p, termWidth-1, d.legTotal)
	d.legTotal = total
	d.drawLocked(w, line)
}

// draw replaces the progress line on screen with line.
func (d *progressDisplay) draw(w io.Writer, line string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drawLocked(w, line)
}

// drawLocked is draw with d.mu held.
func (d *progressDisplay) drawLocked(w io.Writer, line string) {
	if d.shown && line == d.line {
		return
	}
	prev := 0
	if d.shown {
		prev = d.cells
	}
	cells := utf8.RuneCountInString(line)
	_, _ = io.WriteString(w, progressRedraw(line, cells, prev))
	d.shown, d.line, d.cells = true, line, cells
}

// clear erases the progress line, but only when one is on screen: a test
// that drew nothing (off a terminal, or failed before its first report)
// must not have the caller's next output line wiped. The leg's remembered
// total goes with it: the next report belongs to another run.
func (d *progressDisplay) clear(w io.Writer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.leg, d.legTotal = "", 0
	if !d.shown {
		return
	}
	_, _ = io.WriteString(w, progressClear(d.cells))
	d.shown, d.line, d.cells = false, "", 0
}

// PrintProgress redraws the single-line progress display on stdout. It is
// silent when stdout is not a terminal, so piped and redirected output
// never carries carriage returns or a bar. Safe for concurrent use.
func PrintProgress(progress TestProgress) {
	if !isTerminal() {
		return
	}
	stdoutProgress.print(os.Stdout, progress, getTerminalWidth())
}

// ClearProgress erases the progress line PrintProgress drew, leaving the
// cursor at the start of the now-empty line. It does nothing when no
// progress line is on screen. Safe for concurrent use.
func ClearProgress() {
	stdoutProgress.clear(os.Stdout)
}

// progressStage is how a report's Status is drawn.
type progressStage int

const (
	stageRunning progressStage = iota
	stageWaiting
	stageFinishing
	stageFailed
)

// classifyProgressStatus maps a report's Status onto how it is drawn. A
// status that is not one of the lifecycle words names a phase of the test
// (bufferbloat's "baseline"/"uplink"/"downlink", each restarting at 0%)
// and is returned for the label.
func classifyProgressStatus(status string) (stage progressStage, phase string) {
	switch strings.ToLower(status) {
	case "", "running":
		return stageRunning, ""
	case "connecting", "starting":
		return stageWaiting, ""
	case "finishing", "completed":
		return stageFinishing, ""
	case "failed":
		return stageFailed, ""
	}
	return stageRunning, status
}

// progressLabel joins non-empty label parts, such as "[TCP LARGE DOWN]"
// or "[BUFFERBLOAT UPLINK]", without trailing spaces.
func progressLabel(p TestProgress, phase string) string {
	parts := make([]string, 0, 4)
	for _, s := range []string{progressTypeLabel(p.TestType), string(p.TestSize), directionWord(p.Direction), phase} {
		if s != "" {
			parts = append(parts, strings.ToUpper(s))
		}
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// progressTypeLabel is a test type as the progress label names it: its
// wire name, except where that reads badly in a label ("mp_quic" is shown
// as "MP-QUIC", the name the flags and tables use).
func progressTypeLabel(t TestType) string {
	if t == MPQUICTest {
		return "MP-QUIC"
	}
	return string(t)
}

// progressIsTimeBased reports whether a test type's Progress is
// elapsed/duration, which is what lets the line derive the total from it.
// DNS and MTU progress counts queries or addresses instead, so dividing
// elapsed time by it would print a meaningless total.
func progressIsTimeBased(t TestType) bool {
	switch t {
	case TCPTest, TCPFastOpenTest, TLSFastOpenTest, UDPTest, QUICTest, MPQUICTest, BufferbloatTest:
		return true
	}
	return false
}

// finiteNonNegative turns NaN, ±Inf and negative inputs into 0 so no
// arithmetic or formatting below can be handed garbage.
func finiteNonNegative(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

// formatProgressPercent renders the percentage truncated to 0.1, like the
// bar is floored, so the line never reads "100.0%" beside a bar that is
// not yet full; exactly 100 reads "100%" to keep the slot five cells wide.
// The epsilon absorbs float noise from elapsed/duration (2.9/10*100 is
// 28.999...), which would otherwise floor a whole step low.
func formatProgressPercent(pct float64) string {
	if pct >= 100 {
		return "100%"
	}
	return fmt.Sprintf("%.1f%%", math.Min(math.Floor(pct*10+1e-9)/10, 99.9))
}

// formatProgressRate renders a rate in Mbps at three or four significant
// figures with the unit scaled to fit: "512 Kbps", "940.1 Mbps",
// "9.41 Gbps". FormatThroughput is not used: it keeps two decimals at
// every scale ("940.10 Mbps"), which is wider and flickers in the last
// digit on a line redrawn ten times a second. The thresholds sit where
// rounding would carry into the next unit, so "1000.0 Mbps" never shows.
func formatProgressRate(mbps float64) string {
	switch {
	case mbps < 0.9995:
		return fmt.Sprintf("%.0f Kbps", mbps*1000)
	case mbps < 999.95:
		return fmt.Sprintf("%.1f Mbps", mbps)
	case mbps < 99995:
		return fmt.Sprintf("%.2f Gbps", mbps/1e3)
	case mbps < 999950:
		return fmt.Sprintf("%.1f Gbps", mbps/1e3)
	}
	return fmt.Sprintf("%.2f Tbps", mbps/1e6)
}

// progressField is one optional " | ..." segment of the progress line.
type progressField struct {
	text string // the segment, separator included
	slot int    // cells reserved for it (>= its width), so the bar holds its width as the value grows
	keep int    // priority under pressure: the lowest is dropped first
}

// Field priorities, least important first. Byte counts go first (the
// rate and the bar already say the transfer is moving), then the time
// (on a time-based test it restates the percentage), then live loss: it
// is the one figure on a UDP line no other field implies. The rate goes
// last.
const (
	keepData = iota + 1
	keepTime
	keepLoss
	keepRate
)

// newProgressField pads the value's slot to at least minValue cells.
func newProgressField(value string, minValue, keep int) progressField {
	slot := max(utf8.RuneCountInString(value), minValue)
	return progressField{
		text: progressFieldSep + value,
		slot: utf8.RuneCountInString(progressFieldSep) + slot,
		keep: keep,
	}
}

// progressTotal is the duration a time-based report implies, or known
// (the total remembered for the leg, 0 if none) when it implies none.
// While the leg is under way Progress is elapsed/duration*100, so
// elapsed*100/Progress recovers the duration; it is rounded to whole
// seconds so float noise between the two samples cannot make the total
// jitter between redraws. Below 1% the ratio is noise, and at 100% it is
// only elapsed again: every client clamps Progress there while ElapsedTime
// runs on, so a leg 10.6s into a 10s test read "10.6s/11s".
func progressTotal(elapsed, pct, known float64) float64 {
	if pct >= 1 && pct < 100 && elapsed > 0 {
		if total := math.Round(elapsed * 100 / pct); total >= 1 && total < 1e7 {
			return total
		}
	}
	return known
}

// progressTimeField renders the elapsed time and, when the leg's total is
// known (>= 1s), "elapsed/total".
func progressTimeField(elapsed, total float64) (progressField, bool) {
	if elapsed <= 0 {
		return progressField{}, false
	}
	value := fmt.Sprintf("%.1fs", elapsed)
	minValue := 0
	if total >= 1 && total < 1e7 {
		value = fmt.Sprintf("%.1fs/%.0fs", elapsed, total)

		minValue = utf8.RuneCountInString(fmt.Sprintf("%.1fs/%.0fs", total, total))
	}
	return newProgressField(value, minValue, keepTime), true
}

// progressFields builds the optional figures in display order: rate,
// data, time, loss. total is the leg's duration, 0 when unknown.
func progressFields(p TestProgress, elapsed, total float64) []progressField {
	var fields []progressField
	if rate := p.CurrentRate; rate > 0 && !math.IsInf(rate, 0) {
		fields = append(fields, newProgressField(formatProgressRate(rate), progressValueWidth, keepRate))
	}

	switch {
	case p.BytesReceived > 0:
		fields = append(fields, newProgressField("recv "+FormatBytes(p.BytesReceived), len("recv ")+progressValueWidth, keepData))
	case p.PacketsReceived > 0:
		fields = append(fields, newProgressField(fmt.Sprintf("recv %d pkts", p.PacketsReceived), len("recv ")+progressValueWidth, keepData))
	case p.BytesSent > 0:
		fields = append(fields, newProgressField(FormatBytes(p.BytesSent), progressValueWidth, keepData))
	case p.PacketsSent > 0:
		fields = append(fields, newProgressField(fmt.Sprintf("%d pkts", p.PacketsSent), progressValueWidth, keepData))
	}

	if f, ok := progressTimeField(elapsed, total); ok {
		fields = append(fields, f)
	}

	if loss := p.LossPct; loss > 0 && !math.IsInf(loss, 0) {
		fields = append(fields, newProgressField(fmt.Sprintf("loss=%.2f%%", math.Min(loss, 100)), progressLossWidth, keepLoss))
	}
	return fields
}

// fieldSlots is the total width reserved by fields.
func fieldSlots(fields []progressField) int {
	n := 0
	for _, f := range fields {
		n += f.slot
	}
	return n
}

// dropLeastImportant removes the lowest-priority field, keeping the
// others in display order.
func dropLeastImportant(fields []progressField) []progressField {
	lowest := 0
	for i, f := range fields {
		if f.keep < fields[lowest].keep {
			lowest = i
		}
	}
	return append(fields[:lowest:lowest], fields[lowest+1:]...)
}

// truncateProgressLabel shortens "[TCP LARGE DOWN]" to at most avail cells
// while keeping its brackets; under three cells there is no room for a
// label at all.
func truncateProgressLabel(label string, avail int) string {
	runes := []rune(label)
	if len(runes) <= avail {
		return label
	}
	if avail < 3 || len(runes) < 2 {
		return ""
	}
	inner := strings.TrimRight(string(runes[1:avail-1]), " ")
	return "[" + inner + "]"
}

// truncateCells cuts s to at most n cells.
func truncateCells(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// formatProgressLine renders one progress line that never exceeds
// termWidth cells: a line that wraps breaks the "\r" redraw and stacks
// stale copies down the screen. The bracket label names the leg
// ("[TCP LARGE DOWN]") when the report carries a Direction, so the
// operator can tell which half of a bidirectional run the bar belongs to;
// a report without one renders the undirected label.
//
// When space is short the line degrades in a fixed order: optional fields
// are dropped (bytes, then time, then loss, then rate) rather than
// squeezing the bar below minProgressBarWidth; with no fields left the bar
// shrinks and then goes; the label is truncated only as a last resort.
//
// It sees one report alone, so a report at 100% shows elapsed time without
// a total; progressDisplay supplies the leg's total through
// formatProgressLineTotal.
func formatProgressLine(p TestProgress, termWidth int) string {
	line, _ := formatProgressLineTotal(p, termWidth, 0)
	return line
}

// formatProgressLineTotal is formatProgressLine for a leg whose duration
// is known from its earlier reports (knownTotal seconds, 0 if not). It
// returns the line and the total it rendered, derived from this report
// when it can be and knownTotal otherwise, for the caller to remember.
func formatProgressLineTotal(p TestProgress, termWidth int, knownTotal float64) (string, float64) {
	if termWidth <= 0 {
		return "", knownTotal
	}

	stage, phase := classifyProgressStatus(p.Status)
	label := progressLabel(p, phase)
	elapsed := finiteNonNegative(p.ElapsedTime)
	pct := math.Min(finiteNonNegative(p.Progress), 100)
	if stage == stageFinishing {
		pct = 100
	}

	var middle string
	var fields []progressField
	withBar := false
	total := knownTotal
	switch stage {
	case stageWaiting, stageFailed:

		word := "failed"
		if stage == stageWaiting {
			word = strings.ToLower(p.Status) + "..."
		}
		middle = " " + word
		if f, ok := progressTimeField(elapsed, 0); ok {
			fields = append(fields, f)
		}
	default:

		switch {
		case progressIsTimeBased(p.TestType):
			total = progressTotal(elapsed, pct, knownTotal)

		default:
			total = 0
		}
		middle = fmt.Sprintf(" %*s", progressPercentWidth, formatProgressPercent(pct))
		fields = progressFields(p, elapsed, total)
		withBar = true
	}

	labelCells := utf8.RuneCountInString(label)
	middleCells := utf8.RuneCountInString(middle)

	barRoom := 0
	if withBar {
		barRoom = 1 + minProgressBarWidth
	}
	for len(fields) > 0 && labelCells+middleCells+barRoom+fieldSlots(fields) > termWidth {
		fields = dropLeastImportant(fields)
	}

	used := middleCells + fieldSlots(fields)
	bar := 0
	if withBar {
		bar = min(termWidth-labelCells-used-1, maxProgressBarWidth)
		if bar < tinyProgressBarWidth {
			bar = 0
		}
	}
	if bar > 0 {
		used += 1 + bar
	}
	if labelCells+used > termWidth {
		label = truncateProgressLabel(label, termWidth-used)
	}

	var b strings.Builder
	b.WriteString(label)
	b.WriteString(middle)
	if bar > 0 {
		b.WriteByte(' ')
		b.WriteString(RenderProgressBar(pct, bar))
	}
	for _, f := range fields {
		b.WriteString(f.text)
		b.WriteString(strings.Repeat(" ", f.slot-utf8.RuneCountInString(f.text)))
	}
	line := strings.TrimRight(b.String(), " ")
	if label == "" {
		line = strings.TrimLeft(line, " ")
	}
	return truncateCells(line, termWidth), total
}
