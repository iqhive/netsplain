package mpquic

import (
	"context"
	"crypto/tls"
	"github.com/iqhive/netsplain/pkg/common"
	mpq "github.com/qoke/mp-quic-go"
	"testing"
	"time"
)

const unsupportedTestALPN = "netsplain-mpquic-incompatible"

func TestListenerRejectsUnsupportedALPN(t *testing.T) {
	l, err := Listen(ListenConfig{Network: "udp4", Addr: "127.0.0.1:0", Certificate: selfSigned(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := mpq.DialAddr(ctx, listenerAddr(l, "127.0.0.1").String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{unsupportedTestALPN}}, &mpq.Config{MultipathController: mpq.NewDefaultMultipathController(nil)})
	if err == nil {
		_ = conn.CloseWithError(0, "")
		t.Fatal("unsupported ALPN was negotiated")
	}
	accepted := make(chan *ServerConn, 1)
	go func() {
		c, e := l.Accept(ctx)
		if e == nil {
			accepted <- c
		}
	}()
	client := dialTest(t, listenerAddr(l, "127.0.0.1"))
	if got := client.conn.ConnectionState().TLS.NegotiatedProtocol; got != common.MPQUICALPN || !client.Negotiated() {
		t.Fatalf("supported negotiation: %q", got)
	}
	select {
	case server := <-accepted:
		server.Release()
	case <-ctx.Done():
		t.Fatal("supported client was not accepted")
	}
}

func TestDialRejectsUnsupportedALPN(t *testing.T) {
	l, err := Listen(ListenConfig{Network: "udp4", Addr: "127.0.0.1:0", Certificate: selfSigned(t), alpns: []string{unsupportedTestALPN}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{Server: listenerAddr(l, "127.0.0.1"), TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	if err == nil {
		_ = c.Close()
		t.Fatal("unsupported server protocol was negotiated")
	}
	if got := Classify(err); got != ErrProtocolMismatch {
		t.Fatalf("classification %v: %v", got, err)
	}
}
