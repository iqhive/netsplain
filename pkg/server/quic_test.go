package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/quic-go/quic-go"
)

func TestGenerateTLSConfig(t *testing.T) {
	config, err := generateTLSConfig()
	if err != nil {
		t.Fatalf("Failed to generate TLS config: %v", err)
	}

	if config == nil {
		t.Fatal("Generated TLS config is nil")
	}

	if len(config.Certificates) != 1 {
		t.Errorf("Expected 1 certificate, got %d", len(config.Certificates))
	}

	if len(config.NextProtos) != 1 || config.NextProtos[0] != "netsplain-quic" {
		t.Errorf("Unexpected NextProtos: %v", config.NextProtos)
	}
}

// dialQUICStream opens a QUIC session to the test server's listener and one
// bidirectional stream on it, both torn down when the test ends.
func dialQUICStream(t *testing.T, s *Server) (*quic.Conn, *quic.Stream) {
	t.Helper()
	tlsConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"netsplain-quic"}} //nolint:gosec // test server
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	sess, err := quic.DialAddr(ctx, s.quicListener.Addr().String(), tlsConf, nil)
	if err != nil {
		t.Fatalf("dial quic: %v", err)
	}
	t.Cleanup(func() { _ = sess.CloseWithError(0, "done") })
	stream, err := sess.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	return sess, stream
}

// quicTestStream is a raw peer of the framed QUIC throughput protocol: it
// speaks exactly the bytes the client speaks, without the client package.
type quicTestStream struct {
	stream *quic.Stream
	br     *bufio.Reader
	hdr    []byte
	// aligned records that the ack line's trailing newline has been skipped,
	// which can only be done once the server has sent the first binary byte
	// after it (a Peek would otherwise block).
	aligned bool
}

// quicReady sends the init line and consumes the ready ack, returning a peer
// positioned at the first byte after the ack.
func quicReady(t *testing.T, stream *quic.Stream, init map[string]any) *quicTestStream {
	t.Helper()
	if err := json.NewEncoder(stream).Encode(init); err != nil {
		t.Fatalf("init: %v", err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	dec := json.NewDecoder(stream)
	var ack map[string]string
	if err := dec.Decode(&ack); err != nil || ack["status"] != "ready" {
		t.Fatalf("ack: %v %v", ack, err)
	}

	return &quicTestStream{
		stream: stream,
		br:     bufio.NewReaderSize(io.MultiReader(dec.Buffered(), stream), 64*1024),
		hdr:    make([]byte, common.FrameHeaderLen),
	}
}

func (q *quicTestStream) writeFrame(t *testing.T, payload []byte) {
	t.Helper()
	frame := make([]byte, common.FrameHeaderLen+len(payload))
	common.PutFrameHeader(frame, uint32(len(payload)), 0, time.Now())
	copy(frame[common.FrameHeaderLen:], payload)
	_ = q.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := q.stream.Write(frame); err != nil {
		t.Fatalf("write %d-byte frame: %v", len(payload), err)
	}
}

func (q *quicTestStream) writeEnd(t *testing.T) {
	t.Helper()
	end := make([]byte, common.FrameHeaderLen)
	common.PutFrameHeader(end, 0, common.FrameFlagEnd, time.Now())
	_ = q.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := q.stream.Write(end); err != nil {
		t.Fatalf("write end frame: %v", err)
	}
}

// readAck reads one 16-byte per-frame ack: the peer's receive time and the
// echoed send timestamp.
func (q *quicTestStream) readAck(t *testing.T) (received, echoed uint64) {
	t.Helper()
	q.align(t)
	ack := make([]byte, common.QUICAckLen)
	if _, err := io.ReadFull(q.br, ack); err != nil {
		t.Fatalf("read ack: %v", err)
	}
	return binary.BigEndian.Uint64(ack[0:8]), binary.BigEndian.Uint64(ack[8:16])
}

// writeAck answers a server data frame the way the client does: the receive
// time and the frame's own timestamp echoed back.
func (q *quicTestStream) writeAck(t *testing.T, f common.Frame) {
	t.Helper()
	ack := make([]byte, common.QUICAckLen)
	binary.BigEndian.PutUint64(ack[0:8], uint64(time.Now().UnixNano()))
	binary.BigEndian.PutUint64(ack[8:16], f.Timestamp)
	_ = q.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := q.stream.Write(ack); err != nil {
		t.Fatalf("write ack: %v", err)
	}
}

// readHeader reads the next frame header, whatever its kind.
func (q *quicTestStream) readHeader(t *testing.T) common.Frame {
	t.Helper()
	q.align(t)
	f, err := common.ReadFrameHeader(q.br, q.hdr)
	if err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	return f
}

// readResult reads a result frame (header and JSON body).
func (q *quicTestStream) readResult(t *testing.T) *common.TestResult {
	t.Helper()
	f := q.readHeader(t)
	if !f.IsResult {
		t.Fatalf("expected a result frame, got %+v", f)
	}
	result, err := common.ReadResultFrameBody(q.br, f.ResultLen)
	if err != nil {
		t.Fatalf("result frame body: %v", err)
	}
	return result
}

func (q *quicTestStream) expectEOF(t *testing.T) {
	t.Helper()
	if b, err := q.br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the trailer: got byte %#x err %v, want EOF", b, err)
	}
}

func (q *quicTestStream) align(t *testing.T) {
	t.Helper()
	if q.aligned {
		return
	}
	if err := common.SkipJSONLineTail(q.br); err != nil {
		t.Fatalf("skip ack tail: %v", err)
	}
	q.aligned = true
}

// quicUpload runs one framed upload leg of n payload bytes: one data frame,
// its ack, the end frame, and the server's upload result.
func quicUpload(t *testing.T, q *quicTestStream, n int) *common.TestResult {
	t.Helper()
	q.writeFrame(t, make([]byte, n))
	if received, _ := q.readAck(t); received == 0 {
		t.Fatal("ack carries no receive time")
	}
	q.writeEnd(t)
	return q.readResult(t)
}

// The framed protocol over the server's TLS-secured QUIC listener: init,
// ready, one data frame and its ack, end frame, result frame.
func TestQUICWithTLS(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer func() {
		if err := s.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()

	_, stream := dialQUICStream(t, s)
	q := quicReady(t, stream, map[string]any{
		"type": common.QUICTest, "size": common.SmallTest, "duration": 1, "proto": common.QUICProtoVersion,
	})

	result := quicUpload(t, q, 1000)
	if result.Type != common.QUICTest {
		t.Errorf("Unexpected test type: %s", result.Type)
	}
	if result.BytesReceived != 1000 || result.PacketsReceived != 1 {
		t.Errorf("server result bytes=%d packets=%d, want 1000/1", result.BytesReceived, result.PacketsReceived)
	}
}
