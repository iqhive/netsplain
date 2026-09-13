package client

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// probeTimeout bounds how long a single latency probe waits for its echo.
// Without a deadline, a server that stopped answering (or a path that
// black-holed the probe) blocked the whole bufferbloat test indefinitely.
const probeTimeout = 2 * time.Second

// probeTimeoutMs is the censored sample recorded for a probe that was never
// answered: on a reliable stream the round trip was at least this long.
const probeTimeoutMs = float64(probeTimeout) / float64(time.Millisecond)

// handshakeTimeout bounds the wait for the server's "ready" acknowledgment.
const handshakeTimeout = 10 * time.Second

// readDeadliner is the subset of net.Conn / quic.Stream needed to bound reads.
type readDeadliner interface {
	SetReadDeadline(t time.Time) error
}

// probeChannel is the latency side channel of the bufferbloat test: a TCP,
// TLS or QUIC byte stream carrying newline-delimited JSON probes and echoes.
//
// Echo lines are read with a bufio.Reader rather than a json.Decoder because
// a json.Decoder makes any read error, including a deadline timeout, sticky:
// every later Decode would fail and the test would collect no samples.
type probeChannel struct {
	w  io.Writer
	r  *bufio.Reader
	dl readDeadliner
	// pending stores probes not echoed within probeTimeout, keyed by wire
	// timestamp. A reliable stream can deliver these echoes late; record
	// their full round-trip times in late instead of dropping the samples.
	pending map[int64]time.Time
	late    []float64
}

func newProbeChannel(rw io.ReadWriter, dl readDeadliner) *probeChannel {
	return &probeChannel{w: rw, r: bufio.NewReader(rw), dl: dl, pending: make(map[int64]time.Time)}
}

// writeJSONLine sends v encoded as one newline-terminated JSON object, the
// framing the server's json.Decoder-based echo loop expects.
func (p *probeChannel) writeJSONLine(v interface{}) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = p.w.Write(append(line, '\n'))
	return err
}

// handshake sends the session init object and waits for the server's
// acknowledgment line.
func (p *probeChannel) handshake(init interface{}) error {
	if err := p.writeJSONLine(init); err != nil {
		return err
	}
	_ = p.dl.SetReadDeadline(time.Now().Add(handshakeTimeout))
	defer func() { _ = p.dl.SetReadDeadline(time.Time{}) }()
	line, err := p.r.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("waiting for server acknowledgment: %w", err)
	}
	var ack struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(line, &ack); err != nil {
		return fmt.Errorf("malformed server acknowledgment %q: %w", string(line), err)
	}
	if ack.Status != "ready" {
		return fmt.Errorf("server not ready: %q", ack.Status)
	}
	return nil
}

// probe sends one timestamped probe and waits up to probeTimeout for the
// matching echo. It returns the round-trip time in milliseconds with
// ok=true, ok=false when the echo did not arrive in time (the probe is then
// kept pending so its late echo is still credited, see takeLate), or a
// non-nil error when the channel itself failed.
func (p *probeChannel) probe() (rttMs float64, ok bool, err error) {
	sent := time.Now()
	ts := sent.UnixNano()
	if err := p.writeJSONLine(struct {
		Timestamp int64 `json:"timestamp"`
	}{ts}); err != nil {
		return 0, false, fmt.Errorf("send probe: %w", err)
	}

	deadline := sent.Add(probeTimeout)
	for {
		_ = p.dl.SetReadDeadline(deadline)
		line, rerr := p.r.ReadBytes('\n')
		if rerr == nil {
			var resp struct {
				Timestamp int64 `json:"timestamp"`
			}
			if json.Unmarshal(line, &resp) != nil {
				continue
			}
			if resp.Timestamp == ts {
				return float64(time.Since(sent)) / float64(time.Millisecond), true, nil
			}

			p.recordLate(resp.Timestamp)
			continue
		}
		if isTimeout(rerr) {
			p.pending[ts] = sent
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("read probe echo: %w", rerr)
	}
}

func (p *probeChannel) recordLate(ts int64) {
	if sentAt, ok := p.pending[ts]; ok {
		delete(p.pending, ts)
		p.late = append(p.late, float64(time.Since(sentAt))/float64(time.Millisecond))
	}
}

// takeLate returns and clears the round-trip times of probes that were
// answered after they had timed out.
func (p *probeChannel) takeLate() []float64 {
	late := p.late
	p.late = nil
	return late
}

// endPhase closes a measurement phase: it returns the late samples plus one
// censored sample of probeTimeoutMs for every probe still unanswered, and
// forgets those probes so an echo arriving later cannot be attributed to
// the next phase.
func (p *probeChannel) endPhase() []float64 {
	samples := p.takeLate()
	for range p.pending {
		samples = append(samples, probeTimeoutMs)
	}
	p.pending = make(map[int64]time.Time)
	return samples
}

// isTimeout reports whether err is a read-deadline expiry from a net.Conn
// or a QUIC stream.
func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
