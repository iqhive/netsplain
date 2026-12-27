package client

import (
	"slices"

	"github.com/iqhive/netsplain/pkg/common"
)

// attributeUnmarked keeps the path from being blamed for marks this host
// did not apply: it moves such packets from Remarked to NotMarked. refused
// holds the values the system would not set. mayBeIgnored says that it can
// accept a value and not use it (dscpMayBeIgnored); it then did so if no
// value but 0, which an unmarked packet has too, arrived as asked. It
// reports whether that is what happened.
func attributeUnmarked(stats []common.DSCPMatchStat, refused map[int]bool, mayBeIgnored bool) (ignored bool) {
	marksArrived := slices.ContainsFunc(stats, func(s common.DSCPMatchStat) bool { return s.DSCP != 0 && s.Matched > 0 })
	for i := range stats {
		s := &stats[i]
		unused := mayBeIgnored && !marksArrived && s.DSCP != 0 && s.Remarked > 0
		if refused[s.DSCP] || unused {
			s.NotMarked, s.Remarked = s.NotMarked+s.Remarked, 0
		}
		ignored = ignored || unused && !refused[s.DSCP]
	}
	return ignored
}

// dscpOutcome says what a test of one DSCP value shows: received differs
// from sent because the path changed it, or because this host could not be
// relied on to mark the packets (marked is false). received is negative
// when the server could not read it.
func dscpOutcome(sent, received int, marked bool) (remarked, notMarked bool) {
	if received < 0 || received == sent {
		return false, false
	}
	return marked, !marked
}
