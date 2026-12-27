package common

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ImpairmentConfig describes an artificial network impairment the client
// applies to its own outgoing UDP packets, so loss, delay, jitter and
// reordering can be exercised without OS-specific tooling such as Linux tc
// netem. The zero value means no impairment.
type ImpairmentConfig struct {
	// LossPct is the percentage of packets silently dropped before they
	// reach the wire.
	LossPct float64
	// DelayMs is the fixed one-way delay added to every packet.
	DelayMs float64
	// JitterMs is additional random delay, uniformly distributed in
	// [-JitterMs, +JitterMs], added on top of DelayMs.
	JitterMs float64
	// ReorderPct is the percentage of packets held back long enough to
	// arrive after several packets sent right after them.
	ReorderPct float64
}

// Enabled reports whether any impairment is configured.
func (c ImpairmentConfig) Enabled() bool {
	return c.LossPct > 0 || c.DelayMs > 0 || c.JitterMs > 0 || c.ReorderPct > 0
}

// ParseImpairment parses a comma-separated spec such as
// "loss=0.5%,delay=50ms,jitter=10ms,reorder=0.1%" into an ImpairmentConfig.
// An empty spec returns the zero value (no impairment). "loss" and
// "reorder" accept a trailing "%" or a bare number, both meaning percent;
// "delay" and "jitter" accept anything time.ParseDuration understands, or a
// bare number of milliseconds, up to MaxImpairDelay.
func ParseImpairment(spec string) (ImpairmentConfig, error) {
	var cfg ImpairmentConfig
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return cfg, nil
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return ImpairmentConfig{}, fmt.Errorf("invalid impairment term %q: want key=value", part)
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val := strings.TrimSpace(kv[1])
		switch key {
		case "loss":
			pct, err := parseImpairPercent(val)
			if err != nil {
				return ImpairmentConfig{}, fmt.Errorf("invalid loss %q: %w", val, err)
			}
			cfg.LossPct = pct
		case "reorder":
			pct, err := parseImpairPercent(val)
			if err != nil {
				return ImpairmentConfig{}, fmt.Errorf("invalid reorder %q: %w", val, err)
			}
			cfg.ReorderPct = pct
		case "delay":
			ms, err := parseImpairMillis(val)
			if err != nil {
				return ImpairmentConfig{}, fmt.Errorf("invalid delay %q: %w", val, err)
			}
			cfg.DelayMs = ms
		case "jitter":
			ms, err := parseImpairMillis(val)
			if err != nil {
				return ImpairmentConfig{}, fmt.Errorf("invalid jitter %q: %w", val, err)
			}
			cfg.JitterMs = ms
		default:
			return ImpairmentConfig{}, fmt.Errorf("unknown impairment term %q (want loss, delay, jitter or reorder)", key)
		}
	}
	return cfg, nil
}

func parseImpairPercent(v string) (float64, error) {
	v = strings.TrimSuffix(v, "%")
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(f) || f < 0 || f > 100 {
		return 0, fmt.Errorf("must be between 0 and 100")
	}
	return f, nil
}

// MaxImpairDelay is the longest delay and jitter an impairment may have. A
// test ends only once its last packets have been held back for that long,
// so without a limit a slip of the unit makes it run for days.
const MaxImpairDelay = 10 * time.Second

func parseImpairMillis(v string) (float64, error) {
	ms, err := strconv.ParseFloat(v, 64)
	if err != nil {
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, err
		}
		ms = float64(d) / float64(time.Millisecond)
	}
	if math.IsNaN(ms) || ms < 0 || ms > float64(MaxImpairDelay)/float64(time.Millisecond) {
		return 0, fmt.Errorf("must be between 0 and %v", MaxImpairDelay)
	}
	return ms, nil
}
