package client

import (
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// udpImpairment applies a common.ImpairmentConfig to UDP packets as the
// client sends them: dropping a percentage, delaying by a fixed amount plus
// random jitter, and pushing a percentage far enough behind to arrive out of
// order. All of this happens in the client process, so it works the same on
// every platform without OS-specific tooling such as Linux tc netem.
//
// Delay and jitter use a single ordered queue that sleeps and writes in
// send order. Independent timers can fire out of order when scheduled
// together, so only the explicit reorder fraction bypasses the queue using
// separate timers.
//
// The last delay's worth of packets are still in flight (queued or on a
// reorder timer) when the sender stops: stop must be called, and waited on,
// before the connection they are writing to is closed and before the
// end-of-test control packet reports how many packets were actually sent,
// or that tail is silently lost instead of measured.
type udpImpairment struct {
	cfg  common.ImpairmentConfig
	conn net.Conn
	rnd  *rand.Rand
	step time.Duration // nominal inter-packet gap, used to space out reordered packets

	queue    chan queuedUDPPacket
	done     chan struct{}
	pending  sync.WaitGroup // outstanding reorder timers
	stopOnce sync.Once
}

type queuedUDPPacket struct {
	releaseAt time.Time
	data      []byte
}

// newUDPImpairment returns nil when cfg has nothing enabled, so the caller's
// hot path can skip straight to conn.Write with no extra branching,
// allocation, or goroutine. The caller must call stop, and wait for it to
// return, once it is done sending and before closing conn.
func newUDPImpairment(cfg common.ImpairmentConfig, step time.Duration, conn net.Conn) *udpImpairment {
	if !cfg.Enabled() {
		return nil
	}
	im := &udpImpairment{
		cfg:  cfg,
		conn: conn,
		rnd:  rand.New(rand.NewSource(time.Now().UnixNano())),
		step: step,

		queue: make(chan queuedUDPPacket, 16384),
		done:  make(chan struct{}),
	}
	go im.drainQueue()
	return im
}

// stop closes the delay queue and blocks until every packet already queued
// or on a reorder timer has been written. Safe to call more than once (only
// the first call does anything) and on a nil receiver.
func (im *udpImpairment) stop() {
	if im == nil {
		return
	}
	im.stopOnce.Do(func() {
		close(im.queue)
		<-im.done
		im.pending.Wait()
	})
}

// drainQueue writes queued packets strictly in the order they were queued,
// sleeping until each one's release time.
func (im *udpImpairment) drainQueue() {
	defer close(im.done)
	for pkt := range im.queue {
		if d := time.Until(pkt.releaseAt); d > 0 {
			time.Sleep(d)
		}
		_, _ = im.conn.Write(pkt.data)
	}
}

// send writes packet, applying loss, delay/jitter and reordering. A nil
// receiver writes immediately over conn, unimpaired. packet is only read
// before send returns (a delayed or reordered write copies it first), so
// the caller may reuse its buffer for the next packet as soon as send
// returns.
func (im *udpImpairment) send(conn net.Conn, packet []byte) (int, error) {
	if im == nil {
		return conn.Write(packet)
	}
	n := len(packet)

	if im.cfg.LossPct > 0 && im.rnd.Float64()*100 < im.cfg.LossPct {
		return n, nil
	}

	if im.cfg.ReorderPct > 0 && im.step > 0 && im.rnd.Float64()*100 < im.cfg.ReorderPct {
		cp := make([]byte, n)
		copy(cp, packet)
		im.pending.Add(1)
		time.AfterFunc(im.step*4, func() {
			defer im.pending.Done()
			_, _ = conn.Write(cp)
		})
		return n, nil
	}

	delay := time.Duration(im.cfg.DelayMs * float64(time.Millisecond))
	if im.cfg.JitterMs > 0 {
		delay += time.Duration((im.rnd.Float64()*2 - 1) * im.cfg.JitterMs * float64(time.Millisecond))
		if delay < 0 {
			delay = 0
		}
	}
	if delay <= 0 {
		return conn.Write(packet)
	}

	cp := make([]byte, n)
	copy(cp, packet)
	im.queue <- queuedUDPPacket{releaseAt: time.Now().Add(delay), data: cp}
	return n, nil
}
