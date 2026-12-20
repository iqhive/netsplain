package client

import (
	"fmt"
	"strings"

	"github.com/iqhive/netsplain/pkg/common"
)

// Stall-signature rules combine retransmission share, timeout count and
// congestion-window collapse. They identify a connection state, not a path:
// ordinary packet loss can produce the same state, so TFO attribution also
// requires comparison with plain TCP streams.
const (
	// Rule (a): repeated timeouts with the congestion window collapsed.
	stallRuleARTOs    = 3
	stallRuleARetrans = 0.10
	stallRuleACwnd    = 4
	// Rule (b): a large retransmitted share with at least two timeouts,
	// for a stream whose cwnd recovered a little between timeouts.
	stallRuleBRetrans = 0.25
	stallRuleBRTOs    = 2
	// Rule (c) handles kernels without RTO counters. A high retransmitted
	// share must coincide with both congestion-window and ssthresh collapse.
	stallRuleCRetrans  = 0.20
	stallRuleCCwnd     = 4
	stallRuleCSSThresh = 4
)

// classifyStreamStall applies the TCP Fast Open stall signature to one
// stream (d.Kernel must be set; false without it). It is pure and cheap:
// the TCP/TLS test paths call it for every stream they capture, TFO or
// not, so the detector can compare TFO streams with plain ones. reason
// names the rule that matched (e.g. "rto-stall: 4 RTOs, 38% retransmitted,
// cwnd 2/ssthresh 2").
func classifyStreamStall(d *common.TCPStreamDiag) (stalled bool, reason string) {
	if d == nil || d.Kernel == nil {
		return false, ""
	}
	k := d.Kernel
	if k.NoByteCounts {
		// Every rule needs the retransmitted share.
		return false, ""
	}
	ratio := k.RetransRatio()
	if k.NoRTOCounts {
		if ratio >= stallRuleCRetrans && k.SndCwnd <= stallRuleCCwnd && k.SndSSThresh > 0 && k.SndSSThresh <= stallRuleCSSThresh {
			return true, fmt.Sprintf("retransmit-stall: %.0f%% retransmitted, cwnd %s (this kernel does not count RTOs)", ratio*100, cwndText(k))
		}
		return false, ""
	}
	rtos := int(k.TotalRTO)
	switch {
	case rtos >= stallRuleARTOs && ratio >= stallRuleARetrans && k.SndCwnd <= stallRuleACwnd:
		return true, fmt.Sprintf("rto-stall: %d RTOs, %.0f%% retransmitted, cwnd %s", rtos, ratio*100, cwndText(k))
	case ratio >= stallRuleBRetrans && rtos >= stallRuleBRTOs:
		return true, fmt.Sprintf("retransmit-stall: %.0f%% retransmitted, %d RTOs, cwnd %s", ratio*100, rtos, cwndText(k))
	}
	return false, ""
}

// cwndText renders "cwnd/ssthresh", leaving out the kernel's "infinite"
// initial ssthresh.
func cwndText(k *common.TCPKernelStats) string {
	if k.SndSSThresh == 0 || k.SndSSThresh >= 0x7fff0000 {
		return fmt.Sprintf("%d", k.SndCwnd)
	}
	return fmt.Sprintf("%d/ssthresh %d", k.SndCwnd, k.SndSSThresh)
}

// fastOpenAttempt is one TCP Fast Open connection the detector can judge:
// a probe connection or a test stream dialled with TFO.
type fastOpenAttempt struct {
	label   string
	synData *bool
	fail    common.FastOpenClientFail
}

// detectFastOpenProblems is the tfo-path mode's cheap detector: it reads
// in.Probe, the TCPStreams of in.Results and this host's counters since the
// probe, and sends no traffic. Host-configuration problems (client or
// server kernel will not do TFO) only carry a fix hint; path problems
// (cookie never granted, SYN data dropped, kernel blackhole detection,
// uploads stalling after the handshake) set Investigate so the tfo-path
// investigation localises them.
func detectFastOpenProblems(c *Client, in *investigationInput) []common.DetectedProblem {
	if !isTCPFastOpenSupported() || (c != nil && c.fastOpenDisabledByConfig()) {
		return nil
	}
	return detectFastOpenProblemsFrom(in, common.ReadHostCounters, common.ReadFastOpenHostInfo)
}

// detectFastOpenProblemsFrom is detectFastOpenProblems with the host
// readers injected, so tests can feed counter deltas and sysctls.
func detectFastOpenProblemsFrom(in *investigationInput, counters func() common.HostCounters, hostInfo func() common.FastOpenHostInfo) []common.DetectedProblem {
	if in == nil {
		return nil
	}
	probe := in.Probe
	streams, tfoStreams, plainStreams := collectStreams(in.Results)

	if probe == nil && len(streams) == 0 && !anyFastOpenAttempted(in.Results) {
		return nil
	}

	if probe != nil && !probe.Reachable && len(streams) == 0 {
		return nil
	}

	var problems []common.DetectedProblem

	host := hostInfo()
	if probe != nil && (probe.ClientHost.ClientEnabled != nil || probe.ClientHost.Sysctl >= 0) {
		host = probe.ClientHost
	}
	if host.ClientEnabled != nil && !*host.ClientEnabled {
		problems = append(problems, common.DetectedProblem{
			Kind:     common.FastOpenProblemClientDisabled,
			Severity: common.SeverityWarning,
			Summary:  "this host's kernel does not send TCP Fast Open, so the TCP and TLS tests ran without it",
			Evidence: []string{fmt.Sprintf("net.ipv4.tcp_fastopen = %d (bit 0x1, client, is off)", host.Sysctl)},
			FixHint:  host.ClientFixHint(),
		})

		return problems
	}

	serverDisabled := false
	if probe != nil && probe.Server != nil {
		s := probe.Server
		if (s.FastOpen.ServerEnabled != nil && !*s.FastOpen.ServerEnabled) || !s.FastOpenTCPListener {
			serverDisabled = true
			var ev []string
			if s.FastOpen.Sysctl >= 0 {
				ev = append(ev, fmt.Sprintf("server net.ipv4.tcp_fastopen = %d", s.FastOpen.Sysctl))
			}
			if !s.FastOpenTCPListener {
				ev = append(ev, "the server could not enable TCP_FASTOPEN on its TCP listener")
			}
			hint := s.FastOpen.ServerFixHint()
			if hint == "" {
				hint = "on the server: check its log for the TCP_FASTOPEN listener error and that net.ipv4.tcp_fastopen includes 0x2"
			}
			problems = append(problems, common.DetectedProblem{
				Kind:     common.FastOpenProblemServerDisabled,
				Severity: common.SeverityWarning,
				Summary:  "the server does not accept TCP Fast Open, so every TFO connection falls back to a normal handshake",
				Evidence: ev,
				FixHint:  hint,
			})
		}
	}

	attempts := collectAttempts(probe, streams)

	if !serverDisabled && len(attempts) >= 2 {
		all := true
		for _, a := range attempts {
			if a.synData == nil || *a.synData || a.fail != common.FastOpenFailCookieUnavailable {
				all = false
				break
			}
		}
		if all {
			ev := make([]string, 0, len(attempts)+1)
			for _, a := range attempts {
				ev = append(ev, a.label+": no SYN data (cookie-unavailable)")
			}
			hint := "a middlebox may strip TCP option 34 (the TFO cookie); the tfo-path investigation's SYN walk shows which hop"
			if probe != nil && probe.LegacyServer {
				ev = append(ev, "the server is an older netsplain build that does not report its TFO readiness: its kernel may have TFO off")
				hint = "check the server's net.ipv4.tcp_fastopen includes 0x2; otherwise " + hint
			}
			problems = append(problems, common.DetectedProblem{
				Kind:        common.FastOpenProblemCookieNeverGranted,
				Severity:    common.SeverityWarning,
				Summary:     fmt.Sprintf("the server never granted a TCP Fast Open cookie: %d of %d TFO connections fell back to a cookie request", len(attempts), len(attempts)),
				Evidence:    ev,
				FixHint:     hint,
				Investigate: true,
			})
		}
	}

	// SYN data dropped: the kernel's per-connection verdict on a probe
	// connection or a test stream. The host counter for the same failure
	// only corroborates it: it is host-wide, and netsplain's own
	// deliberately failing TFO connections bump it too (the investigation's
	// no-cookie trials and SYN walk, an earlier address's investigation in
	// the same run, a TFO SYN to a port without TFO), so on its own it
	// would raise false "middlebox drops SYN data" problems and start
	// investigations.
	var dropEv []string
	for _, a := range attempts {
		if a.fail == common.FastOpenFailDataNotAcked || a.fail == common.FastOpenFailSYNRetransmitted {
			dropEv = append(dropEv, fmt.Sprintf("%s: %s", a.label, a.fail))
		}
	}
	var delta *common.HostCounterDelta
	if probe != nil && counters != nil {
		delta = counters().Since(probe.Counters)
	}
	if len(dropEv) > 0 && delta != nil && delta.TFOActiveFail > 0 {
		dropEv = append(dropEv, fmt.Sprintf("TcpExt TCPFastOpenActiveFail +%d since the startup probe (host-wide)", delta.TFOActiveFail))
	}
	if len(dropEv) > 0 {
		sev := common.SeverityWarning

		if probe != nil && !probe.Reachable {
			sev = common.SeverityCritical
			dropEv = append(dropEv, "the TFO probe could not reach the server: "+probe.Error)
		}
		problems = append(problems, common.DetectedProblem{
			Kind:        common.FastOpenProblemSYNDataDropped,
			Severity:    sev,
			Summary:     "TCP Fast Open SYN data was not acknowledged or the SYN carrying it had to be retransmitted",
			Evidence:    dropEv,
			FixHint:     "a middlebox drops or strips data on SYNs; the tfo-path investigation's SYN walk shows which hop. Workaround: --use-tcp-fast-open=false",
			Investigate: true,
		})
	}

	if delta != nil && delta.TFOBlackhole > 0 {
		hint := "the kernel suspected a TFO blackhole and disabled active TFO for net.ipv4.tcp_fastopen_blackhole_timeout_sec"
		if host.BlackholeTimeoutSec >= 0 {
			hint += fmt.Sprintf(" (currently %d s)", host.BlackholeTimeoutSec)
		}
		hint += "; fix the path (see the investigation), or set net.ipv4.tcp_fastopen_blackhole_timeout_sec=0 to stop the kernel disabling TFO"
		problems = append(problems, common.DetectedProblem{
			Kind:        common.FastOpenProblemKernelBlackhole,
			Severity:    common.SeverityCritical,
			Summary:     "the kernel's TCP Fast Open blackhole detection fired and disabled active TFO on this host",
			Evidence:    []string{fmt.Sprintf("TcpExt TCPFastOpenBlackhole +%d since the startup probe", delta.TFOBlackhole)},
			FixHint:     hint,
			Investigate: true,
		})
	}

	// Stall after the handshake: TFO streams (SYN data acknowledged)
	// collapsed while no other stream did, or there were no others.
	var stalledTFO []common.TCPStreamDiag
	for _, d := range tfoStreams {
		if streamStalled(d) {
			stalledTFO = append(stalledTFO, d)
		}
	}
	plainStalled := 0
	for _, d := range plainStreams {
		if streamStalled(d) {
			plainStalled++
		}
	}
	if len(stalledTFO) > 0 && plainStalled == 0 {
		ev := make([]string, 0, len(stalledTFO)+1)
		for _, d := range stalledTFO {
			ev = append(ev, describeStalledStream(d))
		}
		other := "no plain (non-TFO) streams ran for comparison"

		control := "(no plain streams ran for comparison)"
		if len(plainStreams) > 0 {
			other = fmt.Sprintf("0 of %d plain (non-TFO) streams stalled", len(plainStreams))
			control = "while plain streams did not"
		}
		ev = append(ev, fmt.Sprintf("%d of %d TFO streams stalled; %s", len(stalledTFO), len(tfoStreams), other))
		problems = append(problems, common.DetectedProblem{
			Kind:     common.FastOpenProblemStall,
			Severity: common.SeverityCritical,
			Summary: fmt.Sprintf("TCP Fast Open uploads stalled after the handshake: %d of %d TFO streams collapsed to repeated timeouts %s",
				len(stalledTFO), len(tfoStreams), control),
			Evidence:    ev,
			FixHint:     "a stateful middlebox likely mishandles TFO connections (the tfo-path investigation localises it); their throughput here is not the path's capacity. Workaround: --use-tcp-fast-open=false",
			Investigate: true,
		})
	}
	return problems
}

// collectStreams gathers every recorded TCP/TLS stream and splits them into
// TFO streams (the kernel says the SYN carried acknowledged data) and the
// rest (plain dials and TFO dials that fell back), which are the control.
func collectStreams(results []common.TestResult) (all, tfo, plain []common.TCPStreamDiag) {
	add := func(r *common.TestResult) {
		for _, d := range r.TCPStreams {
			all = append(all, d)
			switch {
			case d.SYNData != nil && *d.SYNData:
				tfo = append(tfo, d)

			case d.Kernel != nil:
				plain = append(plain, d)
			}
		}
	}
	for i := range results {
		add(&results[i])
		if results[i].Download != nil {
			add(results[i].Download)
		}
	}
	return all, tfo, plain
}

// anyFastOpenAttempted reports whether a result (or its download leg)
// says a TCP Fast Open connection was attempted.
func anyFastOpenAttempted(results []common.TestResult) bool {
	for i := range results {
		if results[i].FastOpenAttempted || (results[i].Download != nil && results[i].Download.FastOpenAttempted) {
			return true
		}
	}
	return false
}

// collectAttempts lists the TFO connections whose kernel verdict is known:
// the probe's connections and the streams dialled with TFO.
func collectAttempts(probe *common.FastOpenProbe, streams []common.TCPStreamDiag) []fastOpenAttempt {
	var out []fastOpenAttempt
	if probe != nil {
		for i, pc := range probe.Connections {
			if pc.SYNData == nil {
				continue
			}
			out = append(out, fastOpenAttempt{label: fmt.Sprintf("probe connection %d", i+1), synData: pc.SYNData, fail: pc.FastOpenClientFail})
		}
	}
	for _, d := range streams {
		if !d.FastOpenAttempted || d.SYNData == nil {
			continue
		}
		out = append(out, fastOpenAttempt{label: fmt.Sprintf("stream %d (%s)", d.Stream, streamKind(d)), synData: d.SYNData, fail: d.FastOpenClientFail})
	}
	return out
}

// streamStalled trusts the test path's classification and re-applies the
// rules for streams recorded without it.
func streamStalled(d common.TCPStreamDiag) bool {
	if d.Stalled {
		return true
	}
	s, _ := classifyStreamStall(&d)
	return s
}

func streamKind(d common.TCPStreamDiag) string {
	if d.TLS {
		return "tls"
	}
	return "tcp"
}

// describeStalledStream is one evidence line, e.g. "stream 0 (tcp, request
// in SYN, early response): 0.5 Mbps, 38% retransmitted, 4 RTOs, cwnd
// 2/ssthresh 2".
func describeStalledStream(d common.TCPStreamDiag) string {
	tags := []string{streamKind(d)}
	if d.SYNData != nil && *d.SYNData {
		switch {
		case d.TLS:
			tags = append(tags, "ClientHello in SYN")

		default:
			tags = append(tags, "request in SYN")
		}
	}
	if d.EarlyResponse {
		tags = append(tags, "early response")
	}
	var facts []string
	facts = append(facts, fmt.Sprintf("%.1f Mbps", d.UploadMbps))
	if k := d.Kernel; k != nil {
		if !k.NoByteCounts {
			facts = append(facts, fmt.Sprintf("%.0f%% retransmitted", k.RetransRatio()*100))
		}
		if !k.NoRTOCounts {
			facts = append(facts, fmt.Sprintf("%d RTOs", k.TotalRTO))
		}
		facts = append(facts, "cwnd "+cwndText(k))
	}
	return fmt.Sprintf("stream %d (%s): %s", d.Stream, strings.Join(tags, ", "), strings.Join(facts, ", "))
}
