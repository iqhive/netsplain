//go:build !windows && !linux && !darwin && !freebsd

package server

// ipRecvTOSOption is 0 where netsplain does not know the platform's
// IP_RECVTOS: IPv4 datagrams then report no wire DSCP.
const ipRecvTOSOption = 0
