package analyze

import "strconv"

// FormatPercent formats a share (0.0244) as a percentage for findings:
// two decimals below 10% ("2.44%", "0.05%"), where loss rates live and one
// decimal would round 0.04% to nothing, and one decimal from 10% ("97.0%").
// A share above zero that two decimals would round to zero is "<0.01%",
// so a few packets of a DSCP value do not read as none. Every analyzer
// uses it, so the same share reads the same in each.
func FormatPercent(share float64) string {
	p := 100 * share
	if p > 0 && p < 0.005 {
		return "<0.01%"
	}
	if p < 10 {
		return strconv.FormatFloat(p, 'f', 2, 64) + "%"
	}
	return strconv.FormatFloat(p, 'f', 1, 64) + "%"
}

// UnknownSideEvidence is the evidence line of a finding judged without
// knowing which end captured (LocalByUnknown): its wording names both
// endpoints instead of "this host", and the flag says how to fix that.
const UnknownSideEvidence = "which end captured is unknown (pass --analyze-pcap-local)"
