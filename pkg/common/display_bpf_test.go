package common

import (
	"encoding/json"
	"strings"
	"testing"
)

func bpfSample() BPFMetrics {
	low, mean, high := 20100.0, 22300.0, 40000.0
	to := uint64(32768)
	return BPFMetrics{
		Label: "IPv4", Address: "192.0.2.1", Available: true, Kernel: "6.12.1",
		Probes: []BPFProbe{
			{Name: BPFProbeRTT, Attached: true},
			{Name: BPFProbeRetransmits, Attached: true, SkippedEvents: 3},
			{Name: BPFProbeQueueDelay, Attached: true},
			{Name: BPFProbeDrops, Attached: true},
			{Name: BPFProbeXDP, Reason: "eth0 already has an XDP program, which was left alone"},
		},
		TCPSmoothedRTT: &BPFDistribution{Samples: 9, MinUs: &low, MeanUs: &mean, MaxUs: &high,
			Histogram: []BPFBucket{{FromUs: 16384, ToUs: &to, Count: 8}, {FromUs: 32768, Count: 1}}},
		Retransmits: &BPFRetransmits{Segments: 12, SYN: 1, FastRecovery: 8, LossRecovery: 2, Other: 1},
		QueueDelay:  &BPFQueueDelay{Interfaces: []BPFInterfaceDelay{{Interface: "eth0", QueuedBuffers: 5}}},
		Drops: &BPFDrops{Packets: 4, ReasonsKnown: true, UnattributedPackets: 2,
			Reasons: []BPFDropReason{{Reason: "QDISC_DROP", Protocol: "tcp", Direction: "to_server", Packets: 4}}},
	}
}

func TestFormatBPFMetrics(t *testing.T) {
	out := strings.Join(strings.Fields(FormatBPFMetrics([]BPFMetrics{bpfSample(), {Address: "192.0.2.2"}})), " ")
	for _, want := range []string{
		"IPv4 (192.0.2.1), Linux 6.12.1",
		"TCP smoothed RTT: min 20.100 / mean 22.300 / max 40.000 ms (9 samples)",
		"Retransmitted: 12 TCP segments (1 SYN, 8 fast recovery, 2 loss recovery, 1 other)",
		"Queue delay: eth0: no buffers; 5 more not timed",
		"Dropped here: 4 packets: QDISC_DROP 4 (tcp to server); 2 more could not be tied to this network namespace",
		"Not available: xdp_ingress: eth0 already has an XDP program, which was left alone",
		"May be short: tcp_retransmits: the kernel skipped the collector for 3 events",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, absent := range []string{"192.0.2.2", "XDP ingress"} {
		if strings.Contains(out, absent) {
			t.Errorf("%q must not be shown:\n%s", absent, out)
		}
	}
	if got := FormatBPFMetrics([]BPFMetrics{{Address: "192.0.2.2", UnavailableReason: "x"}}); got != "" {
		t.Errorf("an unavailable pass printed %q", got)
	}
}

// A missing metric is absent from the JSON, and a counted zero is there.
func TestBPFMetricsJSON(t *testing.T) {
	encode := func(v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if out := encode(TestSummary{}); strings.Contains(out, "bpf_metrics") {
		t.Errorf("a run without --use-bpf mentions it: %s", out)
	}
	if out, want := encode(BPFMetrics{Address: "192.0.2.1", UnavailableReason: "it needs root"}),
		`{"address":"192.0.2.1","available":false,"unavailable_reason":"it needs root"}`; out != want {
		t.Errorf("got %s, want %s", out, want)
	}
	out := encode(bpfSample())
	for _, want := range []string{
		`"name":"xdp_ingress","attached":false,"reason":"eth0 already`,
		`"histogram":[{"from_us":16384,"to_us":32768,"count":8},{"from_us":32768,"count":1}]`,
		`"delay":{"samples":0}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
	if strings.Contains(out, `"xdp_ingress":{`) {
		t.Errorf("the missing XDP count is in the JSON: %s", out)
	}
	if out := encode(BPFMetrics{Available: true, Retransmits: &BPFRetransmits{}}); !strings.Contains(out, `"tcp_retransmits":{"segments":0,`) {
		t.Errorf("a counted zero is missing: %s", out)
	}
}
