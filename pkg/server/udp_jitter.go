package server

import (
	"math"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// udpJitter accumulates interarrival jitter for one UDP session from the
// one-way transit time (arrival - send timestamp) of consecutive data
// packets, as in RFC 3550 §6.4.1. The clock offset between client and
// server is constant over a test, so it cancels in the transit differences
// and no clock synchronisation is required.
type udpJitter struct {
	have        bool
	prevTransit int64 // nanoseconds
	estimate    float64
	sum         float64
	min         float64
	max         float64
	count       int64
}

func (j *udpJitter) observe(transit int64) {
	if j.have {
		d := math.Abs(float64(transit - j.prevTransit))
		j.estimate += (d - j.estimate) / 16
		j.sum += d
		j.count++
		if d > j.max {
			j.max = d
		}
		if j.count == 1 || d < j.min {
			j.min = d
		}
	}
	j.have = true
	j.prevTransit = transit
}

// apply fills the result's jitter fields (milliseconds) when at least one
// interarrival difference was observed.
func (j *udpJitter) apply(r *common.TestResult) {
	if j.count == 0 {
		return
	}
	ms := 1 / float64(time.Millisecond)
	r.MinJitter = j.min * ms
	r.MeanJitter = j.sum / float64(j.count) * ms
	r.MaxJitter = j.max * ms
}
