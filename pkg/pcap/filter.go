package pcap

import (
	"fmt"
	"net"
	"strings"
)

// FilterOptions describes the traffic an automatically generated capture
// filter must include.
type FilterOptions struct {
	// TCPPort, TLSPort, UDPPort and QUICPort are the server ports the tests
	// talk to. A zero port is unknown and produces no clause.
	TCPPort  int
	TLSPort  int
	UDPPort  int
	QUICPort int
	// MPQUICPort is the server's MP-QUIC UDP port (--mp-quic-port), used
	// when the mp_quic test is enabled. Zero produces no clause.
	MPQUICPort int
	// DNSPort and DNSServerAddr are the DNS test's server (--dns-server-port,
	// --dns-server-ip), used when the dns test is enabled. The DNS server is
	// not the netsplain server, so its clause carries its own host clause
	// (none when DNSServerAddr is not an IP literal) and is ORed with the
	// rest of the filter instead of being restricted to ServerAddr.
	DNSPort       int
	DNSServerAddr string
	// ServerAddr restricts the capture to one peer when it is an IP literal
	// (optionally bracketed, optionally with a :port). Hostnames, empty
	// strings and unspecified addresses (0.0.0.0, ::) add no clause.
	ServerAddr string
	// EnabledTests lists the test types (common.TestType strings) whose
	// traffic must be captured.
	EnabledTests []string
}

// GenerateCaptureFilter builds a BPF filter that captures the traffic of every
// enabled test:
//
//   - tcp, tcp_fastopen, bufferbloat: tcp port TCPPort
//   - tls_fastopen, bufferbloat and any other test naming tls: tcp port
//     TLSPort, or tcp port TCPPort when no TLS port is known (the TLS
//     FastOpen client falls back to the TCP port the same way)
//   - udp, qos, mtu, bufferbloat: udp port UDPPort
//   - quic, bufferbloat: udp port QUICPort
//   - mp_quic: udp port MPQUICPort
//   - dns: port DNSPort (UDP and TCP) to DNSServerAddr
//
// Identical clauses are emitted once, in the order tcp, tls, udp, quic,
// mp_quic, and the port clauses are combined with a "host" clause for
// ServerAddr when it names a concrete peer; the DNS clause is then ORed on.
// When no clause applies the filter falls back to "tcp or udp" so a capture
// is never silently empty.
func GenerateCaptureFilter(opts FilterOptions) string {
	var wantTCP, wantTLS, wantUDP, wantQUIC, wantMPQUIC, wantDNS bool
	for _, test := range opts.EnabledTests {
		switch test {
		case "tcp", "tcp_fastopen":
			wantTCP = true
		case "tls_fastopen":
			wantTLS = true
		case "udp", "qos", "mtu":
			wantUDP = true
		case "quic":
			wantQUIC = true
		case "mp_quic":
			wantMPQUIC = true
		case "dns":
			wantDNS = true
		case "bufferbloat":

			wantTCP, wantTLS, wantUDP, wantQUIC = true, true, true, true
		default:
			if strings.Contains(test, "tls") {
				wantTLS = true
			}
		}
	}

	var clauses []string
	add := func(clause string) {
		for _, existing := range clauses {
			if existing == clause {
				return
			}
		}
		clauses = append(clauses, clause)
	}

	if wantTCP && opts.TCPPort > 0 {
		add(fmt.Sprintf("tcp port %d", opts.TCPPort))
	}
	if wantTLS {
		switch {
		case opts.TLSPort > 0:
			add(fmt.Sprintf("tcp port %d", opts.TLSPort))
		case opts.TCPPort > 0:
			add(fmt.Sprintf("tcp port %d", opts.TCPPort))
		}
	}
	if wantUDP && opts.UDPPort > 0 {
		add(fmt.Sprintf("udp port %d", opts.UDPPort))
	}
	if wantQUIC && opts.QUICPort > 0 {
		add(fmt.Sprintf("udp port %d", opts.QUICPort))
	}
	if wantMPQUIC && opts.MPQUICPort > 0 {
		add(fmt.Sprintf("udp port %d", opts.MPQUICPort))
	}

	ports := strings.Join(clauses, " or ")
	host := filterHost(opts.ServerAddr)

	var server string
	switch {
	case ports != "" && host != "":
		server = fmt.Sprintf("(%s) and (host %s)", ports, host)
	case host != "":
		server = "host " + host
	case ports != "":
		server = ports
	}

	dns := ""
	if wantDNS && opts.DNSPort > 0 {
		dns = fmt.Sprintf("port %d", opts.DNSPort)
		if h := filterHost(opts.DNSServerAddr); h != "" {
			dns = fmt.Sprintf("port %d and host %s", opts.DNSPort, h)
		}
	}

	switch {
	case server != "" && dns != "":
		return fmt.Sprintf("(%s) or (%s)", server, dns)
	case server != "":
		return server
	case dns != "":
		return dns
	default:
		return "tcp or udp"
	}
}

// ServerListenerTests returns the test types whose traffic reaches a server
// with the given listeners: tcp, udp and quic always, tls_fastopen when the
// TLS listener runs (tlsPort > 0) and mp_quic when the MP-QUIC listener runs
// (mpquicPort > 0). With the matching FilterOptions ports it makes
// GenerateCaptureFilter cover every port the server listens on.
func ServerListenerTests(tlsPort, mpquicPort int) []string {
	tests := []string{"tcp", "udp", "quic"}
	if tlsPort > 0 {
		tests = append(tests, "tls_fastopen")
	}
	if mpquicPort > 0 {
		tests = append(tests, "mp_quic")
	}
	return tests
}

// filterHost returns the IP literal for a "host" clause, or "" when addr is
// empty, is not an IP literal (a hostname is left to the caller to resolve),
// or is an unspecified bind address such as 0.0.0.0 or :: that would match
// no packets at all. IPv6 brackets and a trailing :port are stripped.
func filterHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}

	ip := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]"))
	if ip == nil {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			ip = net.ParseIP(h)
		}
	}
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// FilterNeedsLoopback reports whether a BPF filter targets the loopback
// interface: it names "localhost" or has a "host <addr>" clause whose address
// is a loopback address (127.0.0.0/8 or ::1). Matching is done on parsed
// addresses, not substrings, so an IPv6 host such as 2001:db8::1 (which
// contains "::1") is not mistaken for loopback.
func FilterNeedsLoopback(filter string) bool {
	if filter == "" {
		return false
	}
	tokens := strings.FieldsFunc(filter, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '(' || r == ')'
	})
	for i, tok := range tokens {
		switch strings.ToLower(tok) {
		case "localhost":
			return true
		case "host":
			if i+1 >= len(tokens) {
				continue
			}
			if ip := net.ParseIP(tokens[i+1]); ip != nil && ip.IsLoopback() {
				return true
			}
		}
	}
	return false
}
