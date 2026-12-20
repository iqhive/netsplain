package common

import (
	"encoding/binary"
	"strings"
	"testing"
)

// darwinTCPInfoBytes lays out a struct tcp_connection_info the way xnu
// returns it, with a distinct value in every field.
func darwinTCPInfoBytes() []byte {
	b := make([]byte, darwinTCPInfoSize)
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	put64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }
	b[0] = 4                 // TCPS_ESTABLISHED
	b[1], b[2] = 7, 6        // send and receive window scales
	put32(4, 0x0f)           // options
	put32(8, 3)              // flags
	put32(12, 230)           // rto, ms
	put32(16, 1448)          // maxseg
	put32(20, 28960)         // snd_ssthresh, bytes
	put32(24, 14480)         // snd_cwnd, bytes
	put32(28, 4<<20)         // snd_wnd
	put32(32, 555)           // snd_sbbytes
	put32(36, 2<<20)         // rcv_wnd
	put32(40, 31)            // rttcur
	put32(44, 25)            // srtt, ms
	put32(48, 3)             // rttvar, ms
	put64(56, 777)           // txpackets
	put64(64, 5_000_000_000) // txbytes
	put64(72, 6_000_000_000) // txretransmitbytes
	put64(80, 888)           // rxpackets
	put64(88, 7_000_000_000) // rxbytes
	put64(96, 1<<32+2896)    // rxoutoforderbytes
	put64(104, 21)           // txretransmitpackets
	return b
}

func TestTCPKernelStatsFromDarwinTCPInfo(t *testing.T) {
	st, err := tcpKernelStatsFromDarwinTCPInfo(darwinTCPInfoBytes())
	if err != nil {
		t.Fatal(err)
	}
	want := TCPKernelStats{
		Source: "TCP_CONNECTION_INFO", NoRTOCounts: true,
		State: 1, Options: 0x0f, SndWScale: 7, RcvWScale: 6,
		RTOUs: 230_000, RTTUs: 25_000, RTTVarUs: 3_000,
		SndMSS: 1448, SndCwnd: 10, SndSSThresh: 20, SndWnd: 4 << 20, RcvWnd: 2 << 20,
		TotalRetrans: 4_143_647, BytesSent: 5_000_000_000, BytesRetrans: 6_000_000_000, BytesReceived: 7_000_000_000,
		BytesReordered: 1<<32 + 2896,
	}
	if *st != want {
		t.Errorf("\n got %+v\nwant %+v", *st, want)
	}
	if st.SegmentCounts() {
		t.Error("macOS reports no segment counters")
	}
	if got := st.EstimatedRetransSegments(); got != want.TotalRetrans {
		t.Errorf("retransmitted segments %d, want %d", got, want.TotalRetrans)
	}

	if _, err := tcpKernelStatsFromDarwinTCPInfo(make([]byte, darwinTCPInfoSize-1)); err == nil || !strings.Contains(err.Error(), "needs 112 bytes, got 111") {
		t.Errorf("short buffer: %v", err)
	}
}

// xnu counts one retransmitted packet per send, and one send can resend
// many segments with TSO, so the byte count has to correct it.
func TestDarwinTCPInfoRetransSegments(t *testing.T) {
	for _, tc := range []struct {
		name           string
		packets, bytes uint64
		mss            uint32
		want           uint32
	}{
		{"nothing resent", 0, 0, 1448, 0},
		{"one TSO send of 45 segments", 1, 45 * 1448, 1448, 45},
		{"last segment partly filled", 1, 45*1448 + 1, 1448, 46},
		{"segments shorter than the MSS", 21, 2100, 1448, 21},
		{"no MSS", 21, 45 * 1448, 0, 21},
		{"more packets than 32 bits hold", 1<<32 + 21, 0, 1448, 0xffffffff},
		{"more segments than 32 bits hold", 1, 1448 << 32, 1448, 0xffffffff},
	} {
		b := darwinTCPInfoBytes()
		binary.LittleEndian.PutUint32(b[16:], tc.mss)
		binary.LittleEndian.PutUint64(b[72:], tc.bytes)
		binary.LittleEndian.PutUint64(b[104:], tc.packets)
		st, err := tcpKernelStatsFromDarwinTCPInfo(b)
		if err != nil {
			t.Fatal(err)
		}
		if st.TotalRetrans != tc.want || st.EstimatedRetransSegments() != tc.want {
			t.Errorf("%s: total %d, estimate %d, want %d", tc.name, st.TotalRetrans, st.EstimatedRetransSegments(), tc.want)
		}
	}
}

// The Fast Open word gives the SYN-data verdict on either end, and the
// reason when an active opener's SYN data did not get through.
func TestDarwinTCPInfoFastOpen(t *testing.T) {
	for _, tc := range []struct {
		name string
		bits uint32
		syn  bool
		fail FastOpenClientFail
	}{
		{"not tried", 0, false, FastOpenFailNone},
		{"client SYN data acknowledged", 1<<3 | 1<<4, true, FastOpenFailNone},
		{"server accepted SYN data", 1 << 5, true, FastOpenFailNone},
		{"cookie requested", 1<<0 | 1<<1, false, FastOpenFailCookieUnavailable},
		{"SYN data not acknowledged", 1 << 3, false, FastOpenFailDataNotAcked},
		{"SYN lost", 1<<2 | 1<<3, false, FastOpenFailSYNRetransmitted},
		{"server sent a cookie", 1<<6 | 1<<7, false, FastOpenFailNone},
	} {
		b := darwinTCPInfoBytes()
		binary.LittleEndian.PutUint32(b[52:], tc.bits)
		st, err := tcpKernelStatsFromDarwinTCPInfo(b)
		if err != nil {
			t.Fatal(err)
		}
		if st.SYNData != tc.syn || (st.Options&0x20 != 0) != tc.syn || st.FastOpenClientFail != tc.fail {
			t.Errorf("%s: SYN data %v, options %#x, fail %v; want %v, %v", tc.name, st.SYNData, st.Options, st.FastOpenClientFail, tc.syn, tc.fail)
		}
	}
}

// freebsdTCPInfoBytes lays out a struct tcp_info of the given size the way
// FreeBSD returns it.
func freebsdTCPInfoBytes(size int, order binary.ByteOrder) []byte {
	b := make([]byte, size)
	put32 := func(off int, v uint32) { order.PutUint32(b[off:], v) }
	b[0] = 4          // TCPS_ESTABLISHED
	b[5] = 0x37       // timestamps, SACK, scaling, offload, Fast Open enabled
	b[6] = 0x67       // little-endian: send 7, receive 6
	put32(8, 230_000) // rto
	put32(16, 1448)   // snd_mss
	put32(20, 1440)   // rcv_mss
	put32(52, 99)     // last_data_recv
	put32(68, 25_000) // rtt
	put32(72, 3_000)  // rttvar
	put32(76, 28960)  // snd_ssthresh, bytes
	put32(80, 14480)  // snd_cwnd, bytes
	put32(96, 2<<20)  // rcv_space
	put32(100, 4<<20) // snd_wnd
	put32(108, 111)   // snd_nxt
	put32(112, 112)   // rcv_nxt
	put32(116, 113)   // toe_tid
	put32(120, 21)    // snd_rexmitpack
	put32(124, 9)     // rcv_ooopack
	put32(128, 114)   // snd_zerowin
	if size > freebsdTCPInfoMinSize {
		put32(176, 0xfffffff0) // snd_una, just before the sequence wraps
		put32(180, 1000)       // snd_max
		put32(184, 115)        // rcv_numsacks
	}
	if size >= 256 {
		put32(196, 12) // rttmin, in a unit the struct does not give
	}
	return b
}

func TestTCPKernelStatsFromFreeBSDTCPInfo(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		// FreeBSD 12, 64-bit 13 and 14, 15, and one that grew again.
		for _, size := range []int{236, 240, 256, 320} {
			st, err := tcpKernelStatsFromFreeBSDTCPInfo(freebsdTCPInfoBytes(size, order), order)
			if err != nil {
				t.Fatalf("%v, %d bytes: %v", order, size, err)
			}
			want := TCPKernelStats{
				Source: "FreeBSD TCP_INFO", NoSYNData: true, NoRTOCounts: true, NoByteCounts: true,
				State: 1, Options: 0x07, SndWScale: 7, RcvWScale: 6,
				RTOUs: 230_000, RTTUs: 25_000, RTTVarUs: 3_000,
				SndMSS: 1448, SndCwnd: 10, SndSSThresh: 20, SndWnd: 4 << 20, RcvWnd: 2 << 20,
				TotalRetrans: 21, RcvOOOPack: 9,
			}
			if order == binary.BigEndian {
				want.SndWScale, want.RcvWScale = 6, 7
			}
			if size > 236 {
				want.BytesInFlight = 1016
			}
			if *st != want {
				t.Errorf("%v, %d bytes:\n got %+v\nwant %+v", order, size, *st, want)
			}
			if st.SegmentCounts() {
				t.Error("FreeBSD reports no segment counters")
			}
			if got := st.EstimatedRetransSegments(); got != 21 {
				t.Errorf("retransmitted segments %d, want the kernel's own 21", got)
			}
		}
	}

	ace := freebsdTCPInfoBytes(256, binary.LittleEndian)
	ace[5] = 0x40
	if st, err := tcpKernelStatsFromFreeBSDTCPInfo(ace, binary.LittleEndian); err != nil || st.Options != 0x08 {
		t.Errorf("Accurate ECN: %+v, %v, want the ECN option", st, err)
	}
	if _, err := tcpKernelStatsFromFreeBSDTCPInfo(make([]byte, 235), binary.LittleEndian); err == nil || !strings.Contains(err.Error(), "needs 236 bytes, got 235") {
		t.Errorf("short buffer: %v", err)
	}
}

// Both kernels number TCP states BSD's way and start with a slow-start
// threshold of 65535<<14, which must read as Linux's "infinite" rather than
// as a number of segments.
func TestBSDStateAndWindows(t *testing.T) {
	for bsd, linux := range []uint8{7, 10, 2, 3, 1, 8, 4, 11, 9, 5, 6, 0} {
		var st TCPKernelStats
		st.setBSDStateAndWindows(uint8(bsd), 1448, 14480, 65535<<14)
		if st.State != linux || st.SndCwnd != 10 || st.SndSSThresh != 0x7fffffff {
			t.Errorf("state %d: %+v, want state %d, cwnd 10, infinite ssthresh", bsd, st, linux)
		}
	}
	var st TCPKernelStats
	st.setBSDStateAndWindows(4, 0, 14480, 28960)
	if st.SndCwnd != 0 || st.SndSSThresh != 0 {
		t.Errorf("windows without an MSS: %+v, want unknown", st)
	}
}
