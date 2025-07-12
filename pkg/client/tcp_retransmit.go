package client

import (
	"github.com/iqhive/netsplain/pkg/common"
	"net"
)

type TCPRetransmitStats struct {
	TotalRetransmissions   uint32
	FastRetransmissions    uint32
	TimeoutRetransmissions uint32
	RTOTimeouts            uint16
	RTORecoveries          uint16
	RTORecoveryTime        uint32
	Method                 string
}

func (c *Client) collectTCPRetransmissions(conn net.Conn) *TCPRetransmitStats {
	if stats := c.tryNativeAPI(conn); stats != nil {
		stats.Method = "native_api"
		return stats
	}

	if stats := c.tryPacketCapture(conn); stats != nil {
		stats.Method = "packet_capture"
		return stats
	}

	return &TCPRetransmitStats{Method: "unavailable"}
}

func (c *Client) tryNativeAPI(conn net.Conn) *TCPRetransmitStats {
	return getTCPRetransmitStats(conn)
}

func (stats *TCPRetransmitStats) applyToTestResult(result *common.TestResult) {
	if stats == nil {
		return
	}

	result.TCPRetransmissions = stats.TotalRetransmissions
	result.TCPTotalRetransmissions = stats.TotalRetransmissions
	result.TCPFastRetransmissions = stats.FastRetransmissions
	result.TCPTimeoutRetransmissions = stats.TimeoutRetransmissions
	result.TCPRTOTimeouts = stats.RTOTimeouts
	result.TCPRTORecoveries = stats.RTORecoveries
	result.TCPRTORecoveryTime = stats.RTORecoveryTime
	result.TCPRetransmitMethod = stats.Method
}
