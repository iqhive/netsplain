//go:build freebsd

package common

import (
	"net"
	"testing"
)

// The running kernel must return a struct the decoder knows or a longer
// one, not one cut off by the buffer.
func TestFreeBSDTCPInfoSize(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	b, err := freebsdTCPInfo(conn.(*net.TCPConn))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("struct tcp_info is %d bytes", len(b))
	if len(b) < freebsdTCPInfoMinSize || len(b) == freebsdTCPInfoBufSize {
		t.Errorf("struct tcp_info is %d bytes, want %d or more and less than the %d-byte buffer", len(b), freebsdTCPInfoMinSize, freebsdTCPInfoBufSize)
	}
}
