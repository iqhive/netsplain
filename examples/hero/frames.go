// Command hero generates the terminal animation used in the README.
package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/iqhive/banner"
	"github.com/iqhive/netsplain/pkg/common"
)

// All styling, wordmark layout, opening animation, SVG and playback live in banner.
// This file owns project text, deterministic demonstrations and reading holds.
type frame = banner.Frame

const (
	cols        = banner.Cols
	rows        = banner.Rows
	plain       = banner.Plain
	dim         = banner.Dim
	muted       = banner.Muted
	bright      = banner.Bright
	lit         = banner.Literal
	hot         = banner.Changed
	on          = banner.On
	off         = banner.Off
	bar         = banner.Bar
	prompt      = banner.Prompt
	caret       = banner.Caret
	full        = banner.Full
	shade       = banner.Shade
	projectName = "netsplain"
	tagline     = "Find out how your network is REALLY performing."
	subline     = "TCP / UDP / QUIC · loss by cause · convergence-aware tests"
	install     = "go build -o netsplain ./cmd/netsplain"
)

var points = []string{"TCP / UDP / QUIC", "loss by cause", "convergence-aware tests"}

type film struct {
	cur, card frame
	frames    []frame
}

func (m *film) cut(ms int) {
	f := m.cur
	f.Hold = time.Duration(ms) * time.Millisecond
	m.frames = append(m.frames, f)
}

// build executes project fixtures; seed controls decorative animation digits.
func build(seed uint64) []frame {
	m := &film{}
	opening, card, err := banner.Opening(banner.Card{
		Word: projectName, Tagline: tagline, Points: points, Install: install,
		Wordmark: banner.WordmarkOptions{Seed: seed}, ReadHold: 2500 * time.Millisecond,
		TaglineReveal: banner.TaglineWithReveal, PointInterval: 200 * time.Millisecond,
	})
	if err != nil {
		panic(err)
	}
	m.frames, m.card = opening, card
	m.throughput()
	m.packets()
	m.cur = m.card
	m.cut(2500)
	m.cur = frame{HiveLogo: true}
	m.cur.Center(14, "IQ Hive", bright)
	m.cur.Center(16, "iqhive.com", muted)
	m.cut(1000)

	extra := 25*time.Second - banner.Duration(m.frames)
	if extra < 0 {
		panic("hero: scene timing exceeds 25 seconds")
	}
	var holds []int
	for i := len(opening); i < len(m.frames)-1; i++ {
		if m.frames[i].Hold >= time.Second {
			holds = append(holds, i)
		}
	}
	for n, i := range holds {
		share := extra / time.Duration(len(holds)-n)
		m.frames[i].Hold += share
		extra -= share
	}
	return m.frames
}

// animation keeps generator failures visible instead of writing guessed output.
func animation(seed uint64) (a banner.Animation, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("hero fixture: %v", p)
		}
	}()
	frames := build(seed)
	a = banner.Animation{Frames: frames, StaticFrame: len(frames) - 2,
		Title:       projectName + " — README demonstration",
		Description: "Illustrative traffic fixtures run through real throughput convergence and UDP loss accounting.",
		Command:     "make hero",
	}
	return a, a.Validate()
}

// typeCommand retains a visible block cursor during each typing step.
func (m *film) typeCommand(command string) {
	for i := 0; i <= len(command); i += 3 {
		m.cur.Clear(3, 5)
		m.cur.Text(2, 3, "$", prompt)
		m.cur.Text(4, 3, command[:i], plain)
		x := 4 + i
		m.cur.Text(x, 3, "▌", caret)
		m.cut(35)
	}
	m.cur.Clear(3, 5)
	m.cur.Text(2, 3, "$", prompt)
	m.cur.Text(4, 3, command, plain)
	m.cut(150)
}

var throughputBytes = []int64{25_000_000, 62_500_000, 100_000_000,
	125_000_000, 125_000_000, 125_000_000, 125_000_000, 125_000_000}

func throughputFixture(n int) []common.IntervalMetric {
	out := make([]common.IntervalMetric, n)
	for i := range out {
		out[i] = common.IntervalMetric{
			Timestamp:  time.Unix(1700000000+int64(i), 0),
			Throughput: common.BytesToMbps(throughputBytes[i], 1),
		}
	}
	return out
}

func (m *film) throughput() {
	m.cur = frame{}
	m.cur.Text(2, 0, "01 / TCP throughput · stop when the rate converges", bright)
	m.cur.Text(2, 1, "Illustrative fixture · actual NetSplain measurement code", muted)
	m.typeCommand("netsplain --client localhost --tcp --mode auto")
	m.cur.Text(2, 5, "Server prerequisite: netsplain --server", muted)
	m.cur.Text(2, 7, "second     receiver throughput                         Mbps", muted)
	for i := range throughputBytes {
		samples := throughputFixture(i + 1)
		rate := samples[i].Throughput
		y := 8 + i
		m.cur.Text(2, y, fmt.Sprintf("%2d", i+1), muted)
		m.cur.Text(13, y, strings.Repeat(string(full), int(rate/25)), bar)
		m.cur.Text(56, y, fmt.Sprintf("%4.0f", rate), bright)
		m.cur.Clear(18, 20)
		status := "sampling / recent 3 s vs baseline 5 s / tolerance 1%"
		if common.HasConverged(samples, 3, 5, .01, 1) {
			status = "converged / recent and baseline both 1000 Mbps"
		}
		m.cur.Text(2, 18, status, hot)
		m.cut(280)
	}
	m.cut(1250)
}

var arrivalOrder = []uint32{0, 1, 3, 2, 4, 6, 7}

func packetFixture(i int) []byte {
	pkt := make([]byte, common.UDPDataHeaderLen+8)
	copy(pkt[common.UDPDataHeaderLen:], "netsplain")
	sum := common.ChecksumUDPPayload(pkt[common.UDPDataHeaderLen:])
	if arrivalOrder[i] == 4 {
		sum++
	}
	binary.BigEndian.PutUint32(pkt[16:20], sum)
	return pkt
}

func (m *film) packets() {
	m.cur = frame{}
	m.cur.Text(2, 0, "02 / UDP loss · three disjoint receiver-side buckets", bright)
	m.cur.Text(2, 1, "Illustrative packet fixture · actual NetSplain receiver code", muted)
	m.typeCommand("netsplain --client localhost --udp --duration 10")
	m.cur.Text(2, 5, "Server prerequisite: netsplain --server", muted)
	m.cur.Text(2, 7, "arrival order", muted)
	m.cur.Text(2, 10, "never arrived", muted)
	m.cur.Text(2, 12, "out of order", muted)
	m.cur.Text(2, 14, "corrupted", muted)
	var stats common.UDPReceiveStats
	for i, seq := range arrivalOrder {
		stats.Observe(seq, common.FlagUDPChecksum, packetFixture(i), time.Unix(1700000000+int64(i), 0))
		m.cur.Text(18+6*i, 7, fmt.Sprintf("[%d]", seq), lit)
		for j, count := range []int64{stats.NeverArrived, stats.OutOfOrder, stats.PayloadCorrupted} {
			y := 10 + 2*j
			m.cur.Clear(y, y+1)
			m.cur.Text(2, y, []string{"never arrived", "out of order", "corrupted"}[j], muted)
			m.cur.Text(20, y, strings.Repeat(string(full), int(count)*8), hot)
			m.cur.Text(32, y, fmt.Sprintf("%d packet", count), bright)
		}
		m.cur.Clear(17, 20)
		note := []string{"packet 0 / receiver starts", "packet 1 / in order",
			"packet 3 / gap at 2: never arrived +1",
			"packet 2 / arrives late: gap moves to out of order",
			"packet 4 / checksum mismatch: corrupted +1",
			"packet 6 / gap at 5: never arrived +1", "packet 7 / in order"}[i]
		m.cur.Text(2, 17, note, plain)
		m.cur.Text(2, 19, fmt.Sprintf("8 sent / %d received / %.1f%% loss (all three buckets)", stats.Packets, stats.LossPct(8)), muted)
		m.cut(320)
	}
	m.cut(1335)
}
