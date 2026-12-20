package common

import (
	"fmt"
	"strings"
)

// FormatBPFMetrics renders the KERNEL METRICS section, or "" when no pass
// had a collector attached (the run already said why).
func FormatBPFMetrics(metrics []BPFMetrics) string {
	var blocks []string
	for i := range metrics {
		if metrics[i].Available {
			blocks = append(blocks, formatBPFMetrics(&metrics[i]))
		}
	}
	if len(blocks) == 0 {
		return ""
	}
	return reportBanner("KERNEL METRICS (eBPF)") + strings.Join(blocks, "\n")
}

// PrintBPFMetrics prints FormatBPFMetrics to stdout, after a blank line;
// nothing when it is empty.
func PrintBPFMetrics(metrics []BPFMetrics) {
	if s := FormatBPFMetrics(metrics); s != "" {
		fmt.Print("\n" + s)
	}
}

func formatBPFMetrics(m *BPFMetrics) string {
	var b strings.Builder
	head := strings.TrimSpace(m.Label + " (" + m.Address + ")")
	if m.Kernel != "" {
		head += ", Linux " + m.Kernel
	}
	b.WriteString(head + "\n")
	row := func(name, text string) {
		writeWrapped(&b, fmt.Sprintf("  %-18s ", name+":"), text, strings.Repeat(" ", 21))
	}
	if m.TCPSmoothedRTT != nil {
		row("TCP smoothed RTT", formatBPFDistribution(m.TCPSmoothedRTT, "samples"))
	}
	if r := m.Retransmits; r != nil {
		text := fmt.Sprintf("%d TCP segments", r.Segments)
		if r.Segments > 0 {
			text += fmt.Sprintf(" (%d SYN, %d fast recovery, %d loss recovery, %d other)", r.SYN, r.FastRecovery, r.LossRecovery, r.Other)
		}
		row("Retransmitted", text)
	}
	if q := m.QueueDelay; q != nil {
		if len(q.Interfaces) == 0 {
			row("Queue delay", "no test packets queued")
		}
		for _, i := range q.Interfaces {
			text := i.Interface + ": " + formatBPFDistribution(&i.Delay, "buffers")
			if missed := i.QueuedBuffers - min(i.Delay.Samples, i.QueuedBuffers); missed > 0 {
				text += fmt.Sprintf("; %d more not timed", missed)
			}
			row("Queue delay", text)
		}
	}
	if d := m.Drops; d != nil {
		row("Dropped here", formatBPFDrops(d))
	}
	if x := m.XDPIngress; x != nil {
		text := fmt.Sprintf("%s: %d packets, %d bytes from the server", x.Interface, x.Packets, x.Bytes)
		if x.GROBypassed {
			text += "; counting them turned GRO off on it for the tests, which can lower the download rate"
		}
		row("XDP ingress", text)
	}
	for _, p := range m.Probes {
		switch {
		case !p.Attached:
			row("Not available", p.Name+": "+p.Reason)
		case p.SkippedEvents > 0:
			row("May be short", fmt.Sprintf("%s: the kernel skipped the collector for %d events", p.Name, p.SkippedEvents))
		}
	}
	return b.String()
}

func formatBPFDistribution(d *BPFDistribution, unit string) string {
	if d.Samples == 0 || d.MinUs == nil || d.MeanUs == nil || d.MaxUs == nil {
		return "no " + unit
	}
	return fmt.Sprintf("min %.3f / mean %.3f / max %.3f ms (%d %s)",
		*d.MinUs/1000, *d.MeanUs/1000, *d.MaxUs/1000, d.Samples, unit)
}

func formatBPFDrops(d *BPFDrops) string {
	text := fmt.Sprintf("%d packets", d.Packets)
	var parts []string
	for _, r := range d.Reasons {
		name := r.Reason
		if name == "" {
			name = "reason not given"
		}
		parts = append(parts, fmt.Sprintf("%s %d (%s %s)", name, r.Packets, r.Protocol, strings.ReplaceAll(r.Direction, "_", " ")))
	}
	if d.UntrackedPackets > 0 {
		parts = append(parts, fmt.Sprintf("%d for reasons past the table's limit", d.UntrackedPackets))
	}
	if len(parts) > 0 {
		text += ": " + strings.Join(parts, ", ")
	}
	if d.UnattributedPackets > 0 {
		text += fmt.Sprintf("; %d more could not be tied to this network namespace", d.UnattributedPackets)
	}
	return text
}
