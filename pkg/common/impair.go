package common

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
