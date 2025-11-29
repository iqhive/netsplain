package server

import (
	"net"
	"testing"

	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
)

func TestMeasurementAcceptance(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "TLS"}[encrypted], func(t *testing.T) {
			cert, key := "", ""
			if encrypted {
				cert, key = generateSelfSignedCert(t)
			}
			s := NewServer("127.0.0.1", 0, 0, 0, 0, false, encrypted, cert, key)
			if err := s.Start(); err != nil {
				t.Fatalf("start measurement server: %v", err)
			}
			defer s.Stop()
			tlsPort := 0
			_ = tlsPort
			if s.tlsListener != nil {
				tlsPort = s.tlsListener.Addr().(*net.TCPAddr).Port
			}
			tcpPort := s.tcpListener.Addr().(*net.TCPAddr).Port
			udpPort := s.udpConn.LocalAddr().(*net.UDPAddr).Port
			_ = udpPort
			c := client.NewClient("127.0.0.1", tcpPort, tlsPort, udpPort, 0, 53, "127.0.0.1", false, encrypted, false, false, true, nil)
			result, err := c.RunTCPTest(common.TCPTestParams{Size: common.SmallTest, Parallel: 1, Duration: 1, BufferSize: 128})
			if err != nil {
				t.Fatalf("measure TCP throughput: %v", err)
			}
			if result.BytesSent <= 0 || result.BytesReceived <= 0 || result.MeanThroughput <= 0 {
				t.Fatalf("empty TCP measurement: %+v", result)
			}
			if !encrypted {
				c = client.NewClient("127.0.0.1", udpPort, tlsPort, udpPort, 0, 53, "127.0.0.1", false, encrypted, false, false, true, nil)
				result, err = c.RunUDPTest(common.UDPTestParams{Size: common.SmallTest, Duration: 1, Bandwidth: 1})
				if err != nil {
					t.Fatalf("measure UDP throughput: %v", err)
				}
				if result.BytesSent <= 0 || result.BytesReceived <= 0 || result.PacketLoss < 0 || result.PacketLoss > 100 {
					t.Fatalf("empty UDP measurement: %+v", result)
				}
			}
			if !encrypted {
				quicPort := s.quicListener.Addr().(*net.UDPAddr).Port
				c = client.NewClient("127.0.0.1", tcpPort, tlsPort, udpPort, quicPort, 53, "127.0.0.1", false, encrypted, false, false, true, nil)
				result, err = c.RunQUICTest(common.QUICTestParams{Size: common.SmallTest, Duration: 1})
				if err != nil {
					t.Fatalf("measure QUIC throughput: %v", err)
				}
				if result.Type != common.QUICTest || result.BytesSent <= 0 || result.BytesReceived <= 0 {
					t.Fatalf("empty QUIC measurement: %+v", result)
				}
			}
		})
	}
}
