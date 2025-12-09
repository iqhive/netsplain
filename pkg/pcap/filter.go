package pcap

import (
	"fmt"
	"net"
	"strings"
)

type FilterOptions struct {
	TCPPort  int
	TLSPort  int
	UDPPort  int
	QUICPort int

	ServerAddr string

	EnabledTests []string
}

func GenerateCaptureFilter(opts FilterOptions) string {
	var wantTCP, wantTLS, wantUDP, wantQUIC bool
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

	ports := strings.Join(clauses, " or ")
	host := filterHost(opts.ServerAddr)

	switch {
	case ports != "" && host != "":
		return fmt.Sprintf("(%s) and (host %s)", ports, host)
	case host != "":
		return "host " + host
	case ports != "":
		return ports
	default:
		return "tcp or udp"
	}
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
