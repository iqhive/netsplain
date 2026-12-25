//go:build (cgo && (linux || darwin)) || (windows && (386 || amd64))

package pcap

import (
	"slices"
	"sync"
	"time"

	"github.com/google/gopacket"
)

const (
	// mergeDelay is how long a packet waits for older ones from the other
	// interfaces. The kernel hands packets over up to a read timeout late.
	mergeDelay = 2 * pcapReadTimeout
	// maxMergeBytes bounds the packets that wait. Past it the oldest wait no
	// longer. When whole packets are captured at more than about 2.7 Gbit/s
	// they wait less than a read timeout, and those of an interface with
	// little traffic can be recorded that much too late.
	maxMergeBytes = 32 << 20
	// frameOverhead is about what a waiting packet takes besides its bytes.
	frameOverhead = 128
	// maxIdleRing is the largest ring that an empty queue keeps.
	maxIdleRing = 1024
)

// capturedFrame is a packet as an interface handed it over.
type capturedFrame struct {
	data []byte
	info gopacket.CaptureInfo
	// arrived is when the capture got it, later than its timestamp.
	arrived time.Time
}

// frameQueue holds the packets of one interface that wait in a merge. They
// go round in ring: a queue that is always in use would otherwise allocate
// several times what passes through it.
type frameQueue struct {
	ring     []capturedFrame
	first, n int
	// left is set once the interface has left the merge.
	left bool
}

func (q *frameQueue) push(f capturedFrame) {
	if q.n == len(q.ring) {
		grown := make([]capturedFrame, max(64, 2*q.n))
		copied := copy(grown, q.ring[q.first:])
		copy(grown[copied:], q.ring[:q.first])
		q.ring, q.first = grown, 0
	}
	q.ring[(q.first+q.n)%len(q.ring)] = f
	q.n++
}

// oldest, newest and pop are only for a queue that is not empty.
func (q *frameQueue) oldest() *capturedFrame { return &q.ring[q.first] }

func (q *frameQueue) newest() *capturedFrame { return &q.ring[(q.first+q.n-1)%len(q.ring)] }

func (q *frameQueue) pop() capturedFrame {
	f := q.ring[q.first]
	q.ring[q.first] = capturedFrame{}
	q.first = (q.first + 1) % len(q.ring)
	q.n--
	if q.n == 0 {
		q.first = 0
		if len(q.ring) > maxIdleRing {
			q.ring = nil
		}
	}
	return f
}

// frameMerger puts the packets of several interfaces in the order of their
// timestamps. A connection's two directions can use different interfaces, and
// an analysis that reads the acknowledgements before the data reports a
// connection full of retransmissions.
type frameMerger struct {
	mu     sync.Mutex
	queues []*frameQueue
	bytes  int
	// record takes the packets in order, one at a time.
	record func(capturedFrame)
}

// join adds an interface to the merge.
func (m *frameMerger) join() *frameQueue {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := &frameQueue{}
	m.queues = append(m.queues, q)
	return q
}

// leave records what q holds and takes it out of the merge.
func (m *frameMerger) leave(q *frameQueue) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if q.left {
		return
	}
	q.left = true
	for q.n > 0 {
		m.recordOldestLocked(m.oldestLocked())
	}
	m.queues = slices.DeleteFunc(m.queues, func(o *frameQueue) bool { return o == q })
}

// add queues a packet of q's interface and records those that have waited
// long enough by now.
func (m *frameMerger) add(q *frameQueue, f capturedFrame) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if q.left {
		return
	}
	// When the clock has been set back, what waits is stamped later than
	// anything to come. It would be held up for as long as another interface
	// is busy.
	if q.n > 0 && q.newest().info.Timestamp.Sub(f.info.Timestamp) > mergeDelay {
		for old := m.oldestLocked(); old != nil; old = m.oldestLocked() {
			m.recordOldestLocked(old)
		}
	}
	q.push(f)
	m.bytes += len(f.data) + frameOverhead
	m.releaseLocked(f.arrived)
}

// release records the packets that have waited long enough at now.
func (m *frameMerger) release(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseLocked(now)
}

func (m *frameMerger) releaseLocked(now time.Time) {
	for {
		q := m.oldestLocked()
		if q == nil || (now.Sub(q.oldest().arrived) < mergeDelay && m.bytes <= maxMergeBytes) {
			return
		}
		m.recordOldestLocked(q)
	}
}

// flush records the packets stamped at or before until, however short they
// have waited. Later ones stay: an interface may still hand over older ones.
func (m *frameMerger) flush(until time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for q := m.oldestLocked(); q != nil && !q.oldest().info.Timestamp.After(until); q = m.oldestLocked() {
		m.recordOldestLocked(q)
	}
}

// oldestLocked returns the queue whose first packet is the oldest of all,
// nil when none waits. An interface's own packets are in order already, but
// for the microseconds by which its CPUs can overtake each other.
func (m *frameMerger) oldestLocked() *frameQueue {
	var oldest *frameQueue
	for _, q := range m.queues {
		if q.n == 0 {
			continue
		}
		if oldest == nil || q.oldest().info.Timestamp.Before(oldest.oldest().info.Timestamp) {
			oldest = q
		}
	}
	return oldest
}

func (m *frameMerger) recordOldestLocked(q *frameQueue) {
	f := q.pop()
	m.bytes -= len(f.data) + frameOverhead
	m.record(f)
}
