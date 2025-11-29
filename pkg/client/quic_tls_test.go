package client

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

func generateTLSConfig() (*tls.Config, error) {
	return &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"netsplain-quic"},
		ServerName:         "",
	}, nil
}

func startQUICServer(t *testing.T) (*quic.Listener, int) {
	tlsConfig, err := generateTLSConfig()
	if err != nil {
		t.Fatalf("Failed to generate TLS config: %v", err)
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConfig, nil)
	if err != nil {
		t.Fatalf("Failed to start QUIC listener: %v", err)
	}

	udpAddr, ok := listener.Addr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("Expected UDP address but got %T", listener.Addr())
	}
	port := udpAddr.Port

	go func() {
		for {
			session, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func(s quic.Connection) {
				defer func() {
					if err := s.CloseWithError(0, "closed"); err != nil {
						t.Logf("Error closing QUIC connection: %v", err)
					}
				}()
				stream, err := s.AcceptStream(context.Background())
				if err != nil {
					return
				}
				defer stream.Close()
				buf := make([]byte, 1024)
				_, err = stream.Read(buf)
				if err != nil {
					return
				}
				if _, err := stream.Write([]byte("ACK")); err != nil {
					return
				}
			}(session)
		}
	}()

	return listener, port
}

func TestQUICWithTLS(t *testing.T) {
	t.Skip("Skipping QUIC TLS test due to instability")

	listener, port := startQUICServer(t)
	defer listener.Close()

	c := NewClient("127.0.0.1", 5201, 5202, 5201, port, 53, "8.8.8.8", true, true, false, false, true, nil)
	t.Logf("Starting QUIC test with port %d", port)

	result, err := c.RunQUICTest(common.QUICTestParams{
		Size:     common.SmallTest,
		Duration: 1,
	})

	retries := 3
	for err != nil && retries > 0 {
		t.Logf("Retry %d: %v", 4-retries, err)
		time.Sleep(200 * time.Millisecond)
		result, err = c.RunQUICTest(common.QUICTestParams{
			Size:     common.SmallTest,
			Duration: 1,
		})
		retries--
	}

	if err != nil {
		t.Fatalf("Failed to run QUIC test: %v", err)
	}

	if result.Type != common.QUICTest {
		t.Errorf("Expected QUIC test type, got %s", result.Type)
	}
}
