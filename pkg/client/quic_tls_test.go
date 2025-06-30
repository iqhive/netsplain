package client

import (
	"crypto/tls"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
	"net"
	"testing"
)

func TestQUICRejectsMissingCertificate(t *testing.T) {
	listener, e := quic.ListenAddr("127.0.0.1:0", &tls.Config{NextProtos: []string{"netsplain-quic"}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	port := listener.Addr().(*net.UDPAddr).Port
	c := NewClient("127.0.0.1", 0, 0, port, 53, "127.0.0.1", false, false, false, false, true, nil)
	if _, e := c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1}); e == nil {
		t.Fatal("uncertificated server accepted")
	}
}
