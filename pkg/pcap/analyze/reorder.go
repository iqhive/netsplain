package analyze

import (
	"bytes"
	"container/heap"
	"time"

	"github.com/google/gopacket"
)

const (
	// reorderWindow is how far behind a newer packet an older one may be in
	// the file. A program that captures on several interfaces writes packets
	// when an interface's buffer is handed over: Wireshark's, a quarter of a
	// second late.
	reorderWindow = time.Second
	// maxReorderBytes bounds the packets held back at a time.
	maxReorderBytes = 64 << 20
	// heldOverhead is about what a held packet takes besides its bytes.
	heldOverhead = 128
)

// reorder puts packets in the order of their timestamps. The analyzers read
// a connection packet by packet, and one whose two directions use different
// interfaces would seem to send data again that is acknowledged further on
// in the file.
type reorder struct {
	emit   func(data []byte, ci gopacket.CaptureInfo, link uint32)
	held   packetHeap
	bytes  int
	count  int64
	newest time.Time
}

// add takes the next packet of the file. It copies data, which the reader
// uses again.
func (r *reorder) add(data []byte, ci gopacket.CaptureInfo, link uint32) {
	ci.AncillaryData = nil // the reader's too; link is what it said
	heap.Push(&r.held, heldPacket{data: bytes.Clone(data), ci: ci, link: link, n: r.count})
	r.count++
	r.bytes += len(data) + heldOverhead
	if ci.Timestamp.After(r.newest) {
		r.newest = ci.Timestamp
	}
	for len(r.held) > 0 && (r.newest.Sub(r.held[0].ci.Timestamp) > reorderWindow || r.bytes > maxReorderBytes) {
		r.release()
	}
}

// flush hands on every packet that is still held.
func (r *reorder) flush() {
	for len(r.held) > 0 {
		r.release()
	}
}

func (r *reorder) release() {
	h := heap.Pop(&r.held).(heldPacket)
	r.bytes -= len(h.data) + heldOverhead
	r.emit(h.data, h.ci, h.link)
}

type heldPacket struct {
	data []byte
	ci   gopacket.CaptureInfo
	link uint32
	// n is the packet's place in the file, for packets with equal stamps.
	n int64
}

// packetHeap is a heap.Interface with the oldest packet first.
type packetHeap []heldPacket

func (h packetHeap) Len() int      { return len(h) }
func (h packetHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h packetHeap) Less(i, j int) bool {
	if c := h[i].ci.Timestamp.Compare(h[j].ci.Timestamp); c != 0 {
		return c < 0
	}
	return h[i].n < h[j].n
}
func (h *packetHeap) Push(x any) { *h = append(*h, x.(heldPacket)) }
func (h *packetHeap) Pop() any {
	last := len(*h) - 1
	x := (*h)[last]
	(*h)[last] = heldPacket{}
	*h = (*h)[:last]
	return x
}
