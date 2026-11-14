package client

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNSServer answers every A/AAAA query with a fixed record and records
// the question types it saw.
type fakeDNSServer struct {
	conn  *net.UDPConn
	mu    sync.Mutex
	types []dnsmessage.Type
}

func startFakeDNS(t *testing.T) *fakeDNSServer {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDNSServer{conn: conn}
	t.Cleanup(func() { conn.Close() })
	go f.serve()
	return f
}

func (f *fakeDNSServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, addr, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		f.mu.Lock()
		f.types = append(f.types, q.Type)
		f.mu.Unlock()

		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: hdr.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess})
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
		switch q.Type {
		case dnsmessage.TypeA:
			_ = b.AResource(rh, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
		case dnsmessage.TypeAAAA:
			_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}})
		}
		out, err := b.Finish()
		if err != nil {
			continue
		}
		_, _ = f.conn.WriteToUDP(out, addr)
	}
}

func (f *fakeDNSServer) seen() []dnsmessage.Type {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]dnsmessage.Type(nil), f.types...)
}

// DNS tests must use the configured server address, port and record type
// rather than the operating system resolver.
func TestDNSTestQueriesConfiguredServer(t *testing.T) {
	f := startFakeDNS(t)
	port := f.conn.LocalAddr().(*net.UDPAddr).Port
	c := NewClient("", 0, 0, 0, 0, port, "127.0.0.1", false, false, false, false, true, nil)

	var result *common.TestResult
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, err = c.RunDNSTest(common.DNSTestParams{Queries: 4, Serial: 2, Parallel: 2, RecordType: "AAAA", RecordName: "example.test."})
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("DNS test hung")
	}
	if err != nil {
		t.Fatalf("RunDNSTest: %v", err)
	}
	if result.PacketsReceived != 4 || result.PacketLoss != 0 {
		t.Fatalf("received %d/4, loss %v: queries did not reach the configured server", result.PacketsReceived, result.PacketLoss)
	}
	seen := f.seen()
	if len(seen) < 4 {
		t.Fatalf("fake server saw %d queries, want at least 4", len(seen))
	}
	for _, typ := range seen {
		if typ != dnsmessage.TypeAAAA {
			t.Fatalf("query type %v sent, want AAAA (record type ignored)", typ)
		}
	}
	if !measured(result.MeanLatency) {
		t.Fatalf("latency not measured: %+v", result)
	}
}
