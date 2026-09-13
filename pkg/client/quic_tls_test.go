package client

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestQUICWithTLS(t *testing.T) {
	_, c := startLocalServer(t, "127.0.0.1", false)
	result, err := c.RunQUICTest(common.QUICTestParams{
		Size:     common.SmallTest,
		Duration: 1,
		OneWay:   true,
	})
	if err != nil {
		t.Fatalf("QUIC TLS throughput: %v", err)
	}
	if result.Type != common.QUICTest || result.BytesReceived <= 0 || result.BytesSent != result.BytesReceived {
		t.Fatalf("QUIC TLS transfer did not deliver the payload: %+v", result)
	}
}
