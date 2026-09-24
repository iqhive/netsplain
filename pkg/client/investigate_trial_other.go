//go:build !linux

package client

import (
	"context"
	"runtime"

	"github.com/iqhive/netsplain/pkg/common"
)

// trialsSupported reports whether this build can run investigation trials:
// they need TCP_FASTOPEN_CONNECT, TCP_QUICKACK and TCP_INFO (Linux).
func trialsSupported() bool { return false }

// portBindable is never asked on this platform.
func portBindable(port int, v6 bool) bool { return false }

// runTFOTrial is unavailable on this platform.
func runTFOTrial(ctx context.Context, sp trialSpec) trialRun {
	return trialRun{InvestigationTrial: common.InvestigationTrial{
		Seq: sp.Seq, Arm: sp.Arm, Port: sp.Port,
		Outcome: common.TrialError,
		Error:   "TCP Fast Open trials need Linux (TCP_FASTOPEN_CONNECT, TCP_INFO); this host runs " + runtime.GOOS,
	}}
}
