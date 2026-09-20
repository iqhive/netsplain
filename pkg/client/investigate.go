package client

import (
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// investigationInput is what a mode's detector and investigation see.
type investigationInput struct {
	Address string
	TCPPort int
	TLSPort int
	Results []common.TestResult
	// Probe is the cached startup TCP Fast Open probe for Address (nil
	// when none ran, e.g. TFO disabled).
	Probe *common.FastOpenProbe
	// Deadline is when the address's investigation budget runs out.
	Deadline time.Time

	mode     string
	progress func(mode, status string)
}
