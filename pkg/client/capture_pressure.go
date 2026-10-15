package client

import (
	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
)

// noteCapturePressure assesses the client's own capture over each leg of a
// throughput result (common.AssessCapturePressure) and records the verdict
// on the leg when the capture may have limited it. The server's verdict for
// a download leg arrives on its result frame and is kept beside it.
func (c *Client) noteCapturePressure(r *common.TestResult, err error) {
	if err != nil || r == nil || c.pcapCapture == nil {
		return
	}
	c.assessCaptureLeg(r)
	if r.Download != nil {
		c.assessCaptureLeg(r.Download)
	}
}

func (c *Client) assessCaptureLeg(leg *common.TestResult) {
	if leg.StartTime.IsZero() || !leg.EndTime.After(leg.StartTime) {
		return
	}
	load, ok := c.pcapCapture.CaptureLoad(leg.StartTime, leg.EndTime)
	if !ok {
		return
	}
	iqlog.Debugf("Client capture load over the %s %s leg: %s", leg.Type, leg.Direction, load)
	leg.AddCapturePressure(common.AssessCapturePressure(common.CaptureSideClient, load))
}
