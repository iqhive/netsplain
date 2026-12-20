package common

// BPFMetrics is what the Linux kernel collectors of --use-bpf
// (pkg/bpfmetrics) counted during one address pass's tests, for the flows
// between this host and the server address on the run's test ports. A
// metric whose collector did not attach, or could not follow the tests'
// packets, is absent, never zero: Probes names it and says why.
type BPFMetrics struct {
	Label   string `json:"label,omitempty"`
	Address string `json:"address"`
	// Available is false when no collector attached; UnavailableReason then
	// says why.
	Available         bool   `json:"available"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
	Kernel            string `json:"kernel,omitempty"`
	// DurationSeconds is how long the collectors were attached.
	DurationSeconds float64 `json:"duration_seconds,omitempty"`

	Probes []BPFProbe `json:"probes,omitempty"`

	// TCPSmoothedRTT is the distribution of the kernel's smoothed RTT on
	// this host's test sockets, one sample each time it changed.
	TCPSmoothedRTT *BPFDistribution `json:"tcp_smoothed_rtt,omitempty"`
	Retransmits    *BPFRetransmits  `json:"tcp_retransmits,omitempty"`
	QueueDelay     *BPFQueueDelay   `json:"queue_delay,omitempty"`
	Drops          *BPFDrops        `json:"drops,omitempty"`
	XDPIngress     *BPFXDPIngress   `json:"xdp_ingress,omitempty"`
}

// BPFProbe is one collector and, when it has no figure, the reason.
type BPFProbe struct {
	Name string `json:"name"`
	// Attached is false when the collector did not attach, and also when it
	// did but what it counted says nothing about the tests.
	Attached bool   `json:"attached"`
	Reason   string `json:"reason,omitempty"`
	// SkippedEvents counts the kernel events (of any traffic, not only the
	// test's) the kernel did not run the collector for, so its metric may
	// be short by up to that many.
	SkippedEvents uint64 `json:"skipped_events,omitempty"`
}

// Names of the collectors in BPFProbe.
const (
	BPFProbeRTT         = "tcp_smoothed_rtt"
	BPFProbeRetransmits = "tcp_retransmits"
	BPFProbeQueueDelay  = "queue_delay"
	BPFProbeDrops       = "drops"
	BPFProbeXDP         = "xdp_ingress"
)

// BPFDistribution summarizes durations. Min, mean and max are nil without
// samples.
type BPFDistribution struct {
	Samples uint64   `json:"samples"`
	MinUs   *float64 `json:"min_us,omitempty"`
	MeanUs  *float64 `json:"mean_us,omitempty"`
	MaxUs   *float64 `json:"max_us,omitempty"`
	// Histogram lists the non-empty power-of-two buckets, ascending.
	Histogram []BPFBucket `json:"histogram,omitempty"`
}

// BPFBucket counts the samples from FromUs up to, not including, ToUs.
// ToUs is nil in the last bucket, which has no upper bound.
type BPFBucket struct {
	FromUs uint64  `json:"from_us"`
	ToUs   *uint64 `json:"to_us,omitempty"`
	Count  uint64  `json:"count"`
}

// BPFRetransmits counts the TCP segments this host retransmitted, by the
// congestion state the kernel held when it sent each one.
type BPFRetransmits struct {
	Segments uint64 `json:"segments"`
	// SYN counts connection attempts sent again.
	SYN uint64 `json:"syn"`
	// FastRecovery counts segments sent after duplicate or selective
	// acknowledgements reported a loss.
	FastRecovery uint64 `json:"fast_recovery"`
	// LossRecovery counts segments sent in the loss state, which a
	// retransmission timeout enters (a path MTU reduction does too).
	LossRecovery uint64 `json:"loss_recovery"`
	// Other counts segments sent in no recovery state: mostly tail loss
	// probes, which the kernel does not mark as such.
	Other uint64 `json:"other"`
}

// BPFQueueDelay is the time packet buffers spent in the queue disciplines
// of the interfaces they left by.
type BPFQueueDelay struct {
	Interfaces []BPFInterfaceDelay `json:"interfaces"`
}

// BPFInterfaceDelay is one interface's queueing delay. A buffer is up to
// 64 KB of segments sent as one unit.
type BPFInterfaceDelay struct {
	Interface string `json:"interface"`
	// QueuedBuffers counts the buffers handed to the interface, and Delay
	// those seen leaving the queue. The rest were dropped in it, still
	// waiting when the tests ended, or split before they could be timed.
	QueuedBuffers uint64          `json:"queued_buffers"`
	Delay         BPFDistribution `json:"delay"`
}

// BPFDrops counts the test packets this host's kernel discarded.
type BPFDrops struct {
	Packets uint64 `json:"packets"`
	// ReasonsKnown is false on kernels that do not say why they drop (before
	// 5.17); Reasons then has no names.
	ReasonsKnown bool            `json:"reasons_known"`
	Reasons      []BPFDropReason `json:"reasons,omitempty"`
	// UnattributedPackets had the test's addresses and ports but no longer
	// said which network namespace they were in; they are in no other count.
	UnattributedPackets uint64 `json:"unattributed_packets,omitempty"`
	// UntrackedPackets did not fit the bounded table of reasons and are in
	// Packets only.
	UntrackedPackets uint64 `json:"untracked_packets,omitempty"`
}

// BPFDropReason is the packets dropped for one reason, protocol and
// direction, most packets first.
type BPFDropReason struct {
	// Reason is the running kernel's own name, without its
	// SKB_DROP_REASON_ prefix; empty when the kernel gives none.
	Reason    string `json:"reason,omitempty"`
	Protocol  string `json:"protocol"`
	Direction string `json:"direction"` // "to_server" or "from_server"
	Packets   uint64 `json:"packets"`
}

// BPFXDPIngress counts frames from the server as they reached an interface,
// before the network stack.
type BPFXDPIngress struct {
	Interface string `json:"interface"`
	Packets   uint64 `json:"packets"`
	// Bytes includes link-layer headers.
	Bytes uint64 `json:"bytes"`
	// GROBypassed is true when the interface has generic receive offload on
	// and receives frames itself: the kernel does not merge its packets
	// while a generic XDP program is attached, which can lower the download
	// rate. It is false on loopback and on a VLAN, bond or other device
	// over a real one, whose packets are merged on the device below.
	GROBypassed bool `json:"gro_bypassed"`
}
