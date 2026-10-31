package analyze

import "strconv"

func FormatPercent(share float64) string {
	p := 100 * share
	if p < 10 {
		return strconv.FormatFloat(p, 'f', 2, 64) + "%"
	}
	return strconv.FormatFloat(p, 'f', 1, 64) + "%"
}

// UnknownSideEvidence is the evidence line of a finding judged without
// knowing which end captured (LocalByUnknown): its wording names both
// endpoints instead of "this host", and the flag says how to fix that.
const UnknownSideEvidence = "which end captured is unknown (pass --analyze-pcap-local)"
