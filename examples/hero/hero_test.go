package main

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iqhive/banner"
	"github.com/iqhive/netsplain/pkg/common"
)

// The displayed numbers come from the demonstration results.
func TestFramesAreComputed(t *testing.T) {
	frames := build(0)
	var all strings.Builder
	for i := range frames {
		all.WriteString(banner.PlainText(&frames[i]))
	}
	for _, want := range []string{"1000", "converged / recent and baseline both 1000 Mbps",
		"8 sent / 7 received / 37.5% loss", "gap moves to out of order"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("no frame shows %q", want)
		}
	}
	samples := throughputFixture(8)
	if common.HasConverged(samples[:7], 3, 5, .01, 1) ||
		!common.HasConverged(samples, 3, 5, .01, 1) {
		t.Fatal("fixture convergence changed")
	}
	var stats common.UDPReceiveStats
	for i, seq := range arrivalOrder {
		stats.Observe(seq, common.FlagUDPChecksum, packetFixture(i), time.Unix(int64(i), 0))
	}
	if stats.NeverArrived != 1 || stats.OutOfOrder != 1 || stats.PayloadCorrupted != 1 ||
		stats.Packets != 7 || stats.LossPct(8) != 37.5 {
		t.Fatalf("unexpected receiver result: %+v", stats)
	}
}

func TestHeroArtifact(t *testing.T) {
	a, err := animation(0)
	if err != nil {
		t.Fatal(err)
	}
	again, err := animation(0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, again) {
		t.Fatal("generation is not deterministic")
	}
	if banner.Duration(a.Frames) != 25*time.Second {
		t.Fatal("loop must be 25 seconds")
	}
	if a.StaticFrame != len(a.Frames)-2 || !a.Frames[len(a.Frames)-1].HiveLogo {
		t.Fatal("final cards")
	}
	for _, want := range []string{tagline, subline, install} {
		if !strings.Contains(banner.PlainText(&a.Frames[a.StaticFrame]), want) {
			t.Fatalf("static card missing %q", want)
		}
	}
	var svg bytes.Buffer
	if err := banner.WriteSVG(&svg, a); err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile("../../docs/hero.svg")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(svg.Bytes(), committed) {
		t.Fatal("stale hero: run make hero-svg from the repository root")
	}
	if svg.Len() >= 500*1024 {
		t.Fatal("hero exceeds 500 KiB")
	}
	decoder := xml.NewDecoder(bytes.NewReader(svg.Bytes()))
	for {
		_, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(svg.String(), "<style>") || !strings.Contains(svg.String(), "prefers-reduced-motion") {
		t.Fatal("SVG animation/fallback missing")
	}
	var out, errs bytes.Buffer
	if run(nil, &out, &errs) != 0 {
		t.Fatal(errs.String())
	}
	if out.String() != banner.PlainText(&a.Frames[a.StaticFrame]) {
		t.Fatal("redirected output is not static card")
	}
}
