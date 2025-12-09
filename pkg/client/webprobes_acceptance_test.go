package client

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestConfiguredDNSAndHTTPMeasurements(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("open loopback UDP socket: %v", err)
	}
	defer sock.Close()
	var queries atomic.Int32
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := sock.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			end := 12
			for end < n && b[end] != 0 {
				end += int(b[end]) + 1
			}
			end += 5
			if end > n {
				continue
			}
			answer := append([]byte(nil), b[:end]...)
			binary.BigEndian.PutUint16(answer[2:4], 0x8180)
			binary.BigEndian.PutUint16(answer[6:8], 1)
			binary.BigEndian.PutUint16(answer[8:10], 0)
			binary.BigEndian.PutUint16(answer[10:12], 0)
			answer = append(answer, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
			queries.Add(1)
			sock.WriteToUDP(answer, a)
		}
	}()
	c := NewClient("127.0.0.1", 0, 0, 0, 0, sock.LocalAddr().(*net.UDPAddr).Port, "127.0.0.1", false, false, false, false, true, nil)
	result, err := c.RunDNSTest(common.DNSTestParams{Queries: 2, Serial: 1, Parallel: 1, RecordType: "A", RecordName: "netsplain.test"})
	if err != nil {
		t.Fatalf("run DNS probe: %v", err)
	}
	if queries.Load() < 2 || result.PacketsReceived != 2 || result.PacketLoss != 0 {
		t.Fatalf("configured resolver was not measured: %+v (%d requests)", result, queries.Load())
	}
	if err := c.performDNSQuery(&common.TestRequest{}, "INVALID", "netsplain.test"); err == nil {
		t.Fatal("unsupported record type accepted")
	}
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "POST" {
			t.Error("method lost")
		}
		w.Write([]byte("measured"))
	}))
	defer srv.Close()
	result, err = c.RunHTTPTest(common.HTTPTestParams{Method: "POST", URL: srv.URL, Payload: "probe", Queries: 3, Serial: 1, Parallel: 2})
	if err != nil {
		t.Fatalf("run HTTP probe: %v", err)
	}
	if requests.Load() != 3 || result.PacketLoss != 0 {
		t.Fatalf("HTTP measurements missing: %+v (%d requests)", result, requests.Load())
	}
}
