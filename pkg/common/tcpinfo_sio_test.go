package common

import (
	"encoding/binary"
	"strings"
	"testing"
)

// sioTCPInfoBytes lays out a TCP_INFO_v<version> the way Windows returns
// it, with a distinct value in every field the decoder reads.
func sioTCPInfoBytes(version int) []byte {
	b := make([]byte, sioTCPInfoSize(version))
	if version == 2 {
		// Newer SDKs append fields to v2; the decoder ignores them.
		b = make([]byte, 152)
	}
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	put64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(b[off:], v) }
	put32(sioOffState, 4) // TCPSTATE_ESTABLISHED
	put32(sioOffMss, 1460)
	put64(8, 12345) // ConnectionTimeMs
	b[16] = 1       // TimestampsEnabled
	put32(sioOffRttUs, 2500)
	put32(sioOffMinRttUs, 1800)
	put32(sioOffBytesInFlight, 29200)
	put32(sioOffCwnd, 14600)
	put32(sioOffSndWnd, 4<<20)
	put32(sioOffRcvWnd, 2<<20)
	put32(44, 1<<20) // RcvBuf
	put64(sioOffBytesOut, 5_000_000_000)
	put64(sioOffBytesIn, 7_000_000)
	put32(sioOffBytesReordered, 2920)
	put32(sioOffBytesRetrans, 14601)
	put32(sioOffFastRetrans, 3)
	put32(sioOffDupAcksIn, 17)
	put32(sioOffTimeoutEpisodes, 2)
	b[sioOffSynRetrans] = 1
	if version >= 1 {
		put32(sioOffSndLimTimeRwin, 40)
		put32(sioOffSndLimTimeCwnd, 900)
		put32(sioOffSndLimTimeSnd, 60)
	}
	if version >= 2 {
		put32(sioOffOutOfOrderPktsIn, 9)
	}
	return b
}

// The decoder reads every field at its MSVC offset, converts Windows'
// units to Linux's (cwnd bytes to segments, send-limit milliseconds to
// microseconds, TCPSTATE to tcpi_state) and marks what Windows does not
// report as unknown.
func TestTCPKernelStatsFromSIOTCPInfo(t *testing.T) {
	for _, version := range []int{0, 1, 2} {
		st, err := tcpKernelStatsFromSIOTCPInfo(sioTCPInfoBytes(version), version)
		if err != nil {
			t.Fatalf("v%d: %v", version, err)
		}
		want := TCPKernelStats{
			Source: "SIO_TCP_INFO v" + string(rune('0'+version)), NoSYNData: true, NoRTOCounts: true,
			State: 1, SndMSS: 1460, RTTUs: 2500, MinRTTUs: 1800, SndCwnd: 10, SndWnd: 4 << 20, RcvWnd: 2 << 20,
			BytesSent: 5_000_000_000, BytesReceived: 7_000_000, BytesRetrans: 14601,
			BytesInFlight: 29200, BytesReordered: 2920, FastRetrans: 3, DupAcksIn: 17, TimeoutEpisodes: 2, SYNRetrans: 1,
		}
		if version >= 1 {
			want.RwndLimitedUs, want.SndbufLimitedUs, want.BusyTimeUs = 40_000, 60_000, 1_000_000
		}
		if version >= 2 {
			want.RcvOOOPack = 9
		}
		if *st != want {
			t.Errorf("v%d:\n got %+v\nwant %+v", version, *st, want)
		}
		if st.SegmentCounts() {
			t.Errorf("v%d: SIO_TCP_INFO has no segment counters", version)
		}
		if got := st.EstimatedRetransSegments(); got != 11 {
			t.Errorf("v%d: 14601 B at MSS 1460 is %d segments, want 11 (rounded up)", version, got)
		}
	}

	if _, err := tcpKernelStatsFromSIOTCPInfo(sioTCPInfoBytes(0), 1); err == nil || !strings.Contains(err.Error(), "TCP_INFO_v1 needs 136 bytes, got 88") {
		t.Errorf("short v1 buffer: %v", err)
	}
	if _, err := tcpKernelStatsFromSIOTCPInfo(sioTCPInfoBytes(2), 3); err == nil {
		t.Error("unknown version decoded")
	}
}
