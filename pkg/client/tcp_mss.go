package client

import (
	"net"

	"github.com/iqhive/netsplain/pkg/common"
)

// tcpEffectiveMSS is the segment size the upload should align its writes to:
// the kernel's TCP_MAXSEG for the connection where the OS exposes it (Linux),
// otherwise the route MTU less the IP and TCP headers, or 0 when neither is
// known.
func tcpEffectiveMSS(c *Client, conn net.Conn) int {
	if mss := common.TCPMaxSeg(conn); mss > 0 {
		return mss
	}
	mtu, err := c.getRouteAwareMTU(c.serverAddr)
	if err != nil || mtu <= 0 {
		return 0
	}
	if isIPv6Host(c.serverAddr) {
		return mtu - 60
	}
	return mtu - 40
}
