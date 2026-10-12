package mpquic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

var (
	testCertOnce sync.Once
	testCert     tls.Certificate
)

// selfSigned returns a throwaway certificate shared by the package's tests.
func selfSigned(t testing.TB) tls.Certificate {
	t.Helper()
	testCertOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		tmpl := x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "mpquic-test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
		if err != nil {
			panic(err)
		}
		testCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	})
	return testCert
}

// hasLoopbackAlias reports whether 127.0.0.2 can be bound (all of
// 127.0.0.0/8 is local on Linux; not necessarily elsewhere).
func hasLoopbackAlias() bool {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func needLoopbackAlias(t *testing.T) {
	t.Helper()
	if !hasLoopbackAlias() {
		t.Skip("127.0.0.2 cannot be bound on this host")
	}
}

// startEchoListener runs an MP-QUIC listener on addr whose sessions echo
// their first stream, and closes it with the test.
func startEchoListener(t *testing.T, addr string) *Listener {
	t.Helper()
	l, err := Listen(ListenConfig{Network: "udp4", Addr: addr, Certificate: selfSigned(t)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				defer c.Release()
				defer func() { _ = c.CloseWithError(0, "done") }()
				s, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				_, _ = io.Copy(s, s)
				_ = s.Close()
				select {
				case <-c.Context().Done():
				case <-time.After(3 * time.Second):
				}
			}()
		}
	}()
	return l
}

// listenerAddr is the listener's address as a client dials it.
func listenerAddr(l *Listener, ip string) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(l.Port()))
}

func dialTest(t *testing.T, server netip.AddrPort, locals ...string) *ClientConn {
	t.Helper()
	var la []netip.Addr
	for _, s := range locals {
		la = append(la, netip.MustParseAddr(s))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{Server: server, LocalAddrs: la, TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatalf("dial %v from %v: %v", server, locals, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// echo writes msg on a new stream, half-closes it and reads the echo.
func echo(t *testing.T, c *ClientConn, msg string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := s.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = s.Close()
	b, err := io.ReadAll(s)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	return string(b)
}
