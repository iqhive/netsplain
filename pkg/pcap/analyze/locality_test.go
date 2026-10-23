package analyze_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"github.com/iqhive/netsplain/pkg/pcap/analyze/analyzetest"
)

// oneConn is a capture of one connection with the given TTLs as captured.
func oneConn(t *testing.T, client, server netip.AddrPort, clientTTL, serverTTL uint8) *analyzetest.Capture {
	t.Helper()
	c := analyzetest.New(t)
	conn := analyzetest.NewTCP(c, c, client, server, analyzetest.ClientTTL(clientTTL), analyzetest.ServerTTL(serverTTL))
	conn.Handshake()
	for i := 0; i < 5; i++ {
		conn.Data(true, 1448)
		conn.ACK(false)
	}
	return c
}

func envOf(t *testing.T, c *analyzetest.Capture, opts analyze.Options) (*analyze.Env, []*analyze.Flow) {
	t.Helper()
	f, rec := analyzetest.Recorder()
	analyzetest.Run(t, c, opts, f)
	return rec.Env, rec.Env.Flows()
}

func TestLocality(t *testing.T) {
	nated := netip.MustParseAddrPort("203.0.113.9:40000")
	for _, tc := range []struct {
		name           string
		client, server netip.AddrPort
		clientTTL      uint8
		serverTTL      uint8
		host           map[string]int
		opts           analyze.Options
		by             string
		local, remote  netip.AddrPort
		mtu            int
	}{
		{name: "client side by ttl", client: client4, server: server4, clientTTL: 64, serverTTL: 52,
			by: analyze.LocalByTTL, local: client4, remote: server4},

		{name: "server side by ttl", client: nated, server: server4, clientTTL: 52, serverTTL: 64,
			by: analyze.LocalByTTL, local: server4, remote: nated},

		{name: "host interfaces", client: client4, server: netip.MustParseAddrPort("192.0.2.9:5201"), clientTTL: 64, serverTTL: 64,
			host: map[string]int{"192.0.2.5": 1500, "127.0.0.1": 65536}, opts: analyze.Options{UseHostAddrs: true},
			by: analyze.LocalByHostInterfaces, local: client4, remote: netip.MustParseAddrPort("192.0.2.9:5201"), mtu: 1500},

		{name: "host address seen remotely", client: nated, server: server4, clientTTL: 52, serverTTL: 64,
			host: map[string]int{"203.0.113.9": 1500}, opts: analyze.Options{UseHostAddrs: true},
			by: analyze.LocalByTTL, local: server4, remote: nated},
		{name: "configured", client: client4, server: server4, clientTTL: 64, serverTTL: 64,
			opts: analyze.Options{LocalAddrs: []netip.Addr{server4.Addr()}},
			by:   analyze.LocalByConfigured, local: server4, remote: client4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.host != nil {
				analyzetest.HostInterfaces(t, tc.host)
			}
			c := oneConn(t, tc.client, tc.server, tc.clientTTL, tc.serverTTL)
			f, rec := analyzetest.Recorder()
			rep := analyzetest.Run(t, c, tc.opts, f)
			env, flow := rec.Env, rec.Env.Flows()[0]
			if env.LocalBy != tc.by || rep.LocalBy != tc.by {
				t.Fatalf("local by %q, want %q; notes %q", env.LocalBy, tc.by, rep.Notes)
			}
			if len(rep.LocalAddrs) != 1 || rep.LocalAddrs[0] != tc.local.Addr().String() {
				t.Fatalf("local addrs %v, want %s", rep.LocalAddrs, tc.local.Addr())
			}
			if env.Locality(tc.local.Addr()) != analyze.LocalityLocal || env.Locality(tc.remote.Addr()) != analyze.LocalityRemote {
				t.Fatalf("locality: %v / %v", env.Locality(tc.local.Addr()), env.Locality(tc.remote.Addr()))
			}
			if env.Remote(flow) != tc.remote || env.Endpoint(tc.local) != "this host" || env.Endpoint(tc.remote) != tc.remote.String() {
				t.Fatalf("remote %s, endpoints %q %q", env.Remote(flow), env.Endpoint(tc.local), env.Endpoint(tc.remote))
			}
			if got := env.SenderLocality(flow, flow.Client == tc.local); got != analyze.LocalityLocal {
				t.Fatalf("the local end's packets have sender locality %v", got)
			}
			if got := env.LocalMTU(tc.local.Addr()); got != tc.mtu {
				t.Fatalf("LocalMTU = %d, want %d", got, tc.mtu)
			}
		})
	}
}

// Without any way to tell the ends apart locality stays unknown, and a
// loopback capture's ends are both local, so neither is "the sender's
// side": direction-dependent wording stays neutral.
func TestLocalityUnknownAndLoopback(t *testing.T) {
	env, flows := envOf(t, oneConn(t, client4, server4, 64, 64), analyze.Options{})
	if env.LocalBy != analyze.LocalByUnknown || env.Locality(client4.Addr()) != analyze.LocalityUnknown {
		t.Fatalf("local by %q, client %v", env.LocalBy, env.Locality(client4.Addr()))
	}
	if env.Endpoint(client4) != client4.String() || env.Remote(flows[0]) != server4 {
		t.Fatalf("endpoint %q remote %s", env.Endpoint(client4), env.Remote(flows[0]))
	}

	lo := netip.MustParseAddrPort("127.0.0.1:40000")
	loSrv := netip.MustParseAddrPort("127.0.0.1:5201")
	env, flows = envOf(t, oneConn(t, lo, loSrv, 64, 64), analyze.Options{UseHostAddrs: true})
	if env.Locality(lo.Addr()) != analyze.LocalityLocal {
		t.Fatal("loopback is not local")
	}
	for _, fromClient := range []bool{true, false} {
		if got := env.SenderLocality(flows[0], fromClient); got != analyze.LocalityUnknown {
			t.Fatalf("loopback sender locality %v", got)
		}
	}
}

// TTL-limited SYNs from the SYN TTL walk and the MSS-clamp hop walk are
// excluded: from a local client, any SYN TTL other than the host's own;
// with locality unknown, unanswered SYNs at TTL 32 or less.
func TestProbeFlows(t *testing.T) {
	c := analyzetest.New(t)
	for i := 0; i < 2; i++ {
		conn := analyzetest.NewTCP(c, c, netip.AddrPortFrom(client4.Addr(), uint16(41000+i)), server4, analyzetest.ServerTTL(52))
		conn.Handshake()
		conn.Data(true, 1448)
		conn.ACK(false)
	}
	for ttl := uint8(1); ttl <= 3; ttl++ {
		probe := analyzetest.NewTCP(c, c, netip.AddrPortFrom(client4.Addr(), uint16(42000+int(ttl))), server4)
		probe.SYN(0, analyzetest.TTL(ttl))
	}
	env, flows := envOf(t, c, analyze.Options{})
	if env.LocalBy != analyze.LocalByTTL {
		t.Fatalf("local by %q", env.LocalBy)
	}
	var probes []string
	for _, f := range flows {
		if env.Excluded(f) == "TTL-limited probe" {
			probes = append(probes, f.ID)
		}
	}
	if len(probes) != 3 || !strings.Contains(probes[0], ":42001>") {
		t.Fatalf("probes %v", probes)
	}

	u := analyzetest.New(t)
	walk := analyzetest.NewTCP(u, u, client4, server4)
	walk.SYN(0, analyzetest.TTL(5))
	plain := analyzetest.NewTCP(u, u, netip.AddrPortFrom(client4.Addr(), 41500), server4)
	plain.SYN(0)
	env, flows = envOf(t, u, analyze.Options{})
	if env.LocalBy != analyze.LocalByUnknown || env.Excluded(flows[0]) != "TTL-limited probe" || env.Excluded(flows[1]) != "" {
		t.Fatalf("local by %q, excluded %q / %q", env.LocalBy, env.Excluded(flows[0]), env.Excluded(flows[1]))
	}
}
