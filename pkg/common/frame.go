package common

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// Frame is one decoded frame header of the QUIC throughput / TCP download
// framing (layout in wire.go). A result frame sets IsResult and ResultLen;
// every other frame fills Length, Flags and Timestamp.
type Frame struct {
	Length    uint32
	Flags     uint32
	Timestamp uint64
	IsResult  bool
	ResultLen uint64
}

// errFrameHeaderBuffer is returned when the caller's scratch buffer cannot
// hold a header; callers keep one FrameHeaderLen buffer per connection so a
// hot receive loop does not allocate per frame.
var errFrameHeaderBuffer = errors.New("frame header buffer shorter than FrameHeaderLen")

// ReadFrameHeader reads exactly FrameHeaderLen bytes into hdr and decodes
// them. A short read surfaces as io.ErrUnexpectedEOF (io.EOF when nothing at
// all was read), which lets a receiver tell a clean half-close apart from a
// sender that stopped mid-frame.
func ReadFrameHeader(r io.Reader, hdr []byte) (Frame, error) {
	if len(hdr) < FrameHeaderLen {
		return Frame{}, errFrameHeaderBuffer
	}
	hdr = hdr[:FrameHeaderLen]
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Frame{}, err
	}
	if binary.BigEndian.Uint64(hdr[0:8]) == ResultMarker {
		return Frame{IsResult: true, ResultLen: binary.BigEndian.Uint64(hdr[8:16])}, nil
	}
	return Frame{
		Length:    binary.BigEndian.Uint32(hdr[0:4]),
		Flags:     binary.BigEndian.Uint32(hdr[4:8]),
		Timestamp: binary.BigEndian.Uint64(hdr[8:16]),
	}, nil
}

// PutFrameHeader encodes a data or end frame header into hdr[:FrameHeaderLen].
func PutFrameHeader(hdr []byte, length, flags uint32, ts time.Time) {
	binary.BigEndian.PutUint32(hdr[0:4], length)
	binary.BigEndian.PutUint32(hdr[4:8], flags)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(ts.UnixNano()))
}

// WriteResultFrame marshals r and writes header and body with a single
// Write, so a concurrent reader on the other side can never observe a header
// without its body when the writer is torn down between the two.
func WriteResultFrame(w io.Writer, r *TestResult) error {
	body, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode result frame: %w", err)
	}
	if len(body) > MaxResultFrameBytes {
		return fmt.Errorf("result frame of %d bytes exceeds the %d byte limit", len(body), MaxResultFrameBytes)
	}
	frame := make([]byte, FrameHeaderLen+len(body))
	binary.BigEndian.PutUint64(frame[0:8], ResultMarker)
	binary.BigEndian.PutUint64(frame[8:16], uint64(len(body)))
	copy(frame[FrameHeaderLen:], body)
	_, err = w.Write(frame)
	return err
}

// ReadResultFrameBody reads and unmarshals the n-byte JSON body that follows
// a result header. The bound is checked before anything is allocated, so a
// peer cannot make the reader reserve memory for a length it never sends.
func ReadResultFrameBody(r io.Reader, n uint64) (*TestResult, error) {
	if n > MaxResultFrameBytes {
		return nil, fmt.Errorf("result frame of %d bytes exceeds the %d byte limit", n, MaxResultFrameBytes)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	var result TestResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("malformed result frame: %w", err)
	}
	return &result, nil
}

// copyCountedChunk is the largest single read CopyCounted makes; the buffers
// are pooled because a fast download completes thousands of frames a second.
const copyCountedChunk = 64 * 1024

var copyCountedPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyCountedChunk)
		return &buf
	},
}

// CopyCounted discards n bytes from src in pieces of at most 64 KiB, calling
// onRead(k) after each piece with the k bytes it consumed, so a receiver can
// account throughput and progress as the payload arrives rather than once
// per (possibly multi-second) frame. A source that ends early yields
// io.ErrUnexpectedEOF; onRead has by then reported every byte that did arrive.
func CopyCounted(src io.Reader, n int64, onRead func(int)) error {
	if n <= 0 {
		return nil
	}
	bufp := copyCountedPool.Get().(*[]byte)
	defer copyCountedPool.Put(bufp)
	buf := *bufp
	for n > 0 {
		want := int64(len(buf))
		if n < want {
			want = n
		}
		k, err := src.Read(buf[:want])
		if k > 0 {
			n -= int64(k)
			if onRead != nil {
				onRead(k)
			}
		}
		if err != nil {
			if err == io.EOF {
				if n == 0 {
					return nil
				}
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}
