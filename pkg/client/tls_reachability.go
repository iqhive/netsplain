package client

import (
	"context"
	"fmt"
	"net"
	"time"
)

// tlsReachabilityTimeout bounds the TLS port check: a refused port answers
// at once, a filtered one would otherwise hold the run for the full dial
// timeout before the TLS tests even start.
const tlsReachabilityTimeout = 3 * time.Second

// CheckTLSReachability reports whether the configured TLS port is usable
// so the CLI can skip implicitly selected TLS tests when unavailable.
// A matching ServerInfo.TLSPort advertisement determines availability.
// Without that information, or when a port mapping may apply, a short TCP
// connect checks reachability without starting a TLS measurement.
func (c *Client) CheckTLSReachability() error {
	if c.serverTLSPort <= 0 {
		return fmt.Errorf("no TLS port configured")
	}
	addresses, err := c.resolveAddresses(c.serverAddr)
	if err != nil {
		return err
	}
	var lastErr error
	for _, addr := range addresses {
		p := c.cachedFastOpenProbe(joinHostPort(addr, c.serverTCPPort))
		if p == nil && len(addresses) == 1 {
			p = c.FastOpenProbeFor(c.serverAddr)
		}
		if p != nil && p.Server != nil {
			if p.Server.TLSPort == 0 {
				lastErr = fmt.Errorf("the server reports no TLS listener (started with --tls-listener=false, or its TLS port could not be opened)")
				continue
			}
			if p.Server.TLSPort == c.serverTLSPort {
				return nil
			}

		}

		ctx, cancel := context.WithTimeout(c.baseContext(), tlsReachabilityTimeout)
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", joinHostPort(addr, c.serverTLSPort))
		cancel()
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = fmt.Errorf("server has no TLS listener on port %d (older server or --tls-listener=false): %w", c.serverTLSPort, err)
		if c.baseContext().Err() != nil {
			return context.Cause(c.baseContext())
		}
	}
	return lastErr
}
