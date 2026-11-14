//go:build windows

package client

import (
	"math"
	"net"

	"github.com/iqhive/netsplain/pkg/common"
)

// getTCPRetransmitStats reads the connection's SIO_TCP_INFO (no elevation
// needed, unlike GetPerTcpConnectionEStats, whose counters only collect
// once an administrator enables them per connection). Windows counts
// retransmitted bytes, fast retransmit episodes and timeout episodes; the
// total is the bytes at the send MSS, rounded up, and the timeout count is
// episodes, not each backed-off RTO. nil when the statistics cannot be
// read, so the caller falls back instead of reporting zeros.
func getTCPRetransmitStats(conn net.Conn) *TCPRetransmitStats {
	ks, ok := common.ReadTCPKernelStats(conn)
	if !ok {
		return nil
	}
	return &TCPRetransmitStats{
		TotalRetransmissions:   ks.EstimatedRetransSegments(),
		FastRetransmissions:    ks.FastRetrans,
		TimeoutRetransmissions: ks.TimeoutEpisodes,
		RTOTimeouts:            uint16(min(ks.TimeoutEpisodes, math.MaxUint16)),
	}
}
