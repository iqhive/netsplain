package server

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
)

func TestBasicMeasurements(t *testing.T) {
	s := NewServer("127.0.0.1", 0, false)
	if err := s.Start(); err != nil {
		t.Fatalf("start measurement server: %v", err)
	}
	defer s.Stop()
	c := client.NewClient("127.0.0.1", s.port, false)
	tcp, err := c.RunTCPTest(common.SmallTest, 1, 1, 128)
	if err != nil {
		t.Fatalf("measure TCP throughput: %v", err)
	}
	if tcp.BytesSent <= 0 || tcp.BytesReceived <= 0 || tcp.MeanThroughput <= 0 {
		t.Fatalf("no TCP measurement: %+v", tcp)
	}
	udp, err := c.RunUDPTest(common.SmallTest, 1, 1)
	if err != nil {
		t.Fatalf("measure UDP throughput: %v", err)
	}
	if udp.BytesSent <= 0 || udp.BytesReceived <= 0 || udp.PacketLoss < 0 || udp.PacketLoss > 100 {
		t.Fatalf("no UDP measurement: %+v", udp)
	}
}
