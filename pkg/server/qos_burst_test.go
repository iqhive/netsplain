//go:build !windows

package server

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/iqhive/netsplain/pkg/common"
)

// TestQoSBurstEchoProtocol verifies the burst protocol end to end:
//   - every burst packet is echoed back, including the one that creates the
//     session (the client waits for an echo of every packet it sent), and
//   - the server-side ordering analysis is included in the final result
//     before serialization.
//   - a packet with an out-of-range header DSCP is still echoed (the echo is
//     unconditional) but is excluded from the server's per-session ordering
//     and per-DSCP bookkeeping.
//
// decodeBurstDSCPMatch reads the compact wire rows the server publishes at
// QoSResults["dscp_match"] and rebuilds the domain statistics. The compact
// form carries [dscp, matched, remarked, unknown] per value; Sent is only
// known to the client, so callers here assert on the wire outcome fields.
func decodeBurstDSCPMatch(t *testing.T, result common.TestResult) []common.DSCPMatchStat {
	t.Helper()
	raw, ok := result.QoSResults["dscp_match"]
	if !ok {
		t.Fatalf("expected dscp_match in QoSResults, got %v", result.QoSResults)
	}
	rows, ok := raw.([]common.DSCPMatchCompactRow)
	if !ok {
		encoded, err := json.Marshal(raw)
		if err != nil {
			t.Fatalf("re-encode dscp_match: %v", err)
		}
		if err := json.Unmarshal(encoded, &rows); err != nil {
			t.Fatalf("dscp_match is not the compact row form: %T (%v)", raw, raw)
		}
	}
	return common.DecodeDSCPMatch(rows)
}

func TestQoSBurstEchoProtocol(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Skipf("could not start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	udpPort := s.GetUDPPort()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()

	const bursts = 2
	dscpValues := common.MajorDSCPValues
	legitPackets := bursts * len(dscpValues)
	totalToSend := legitPackets + 1

	var echoed []common.PacketInfo
	recvSeqPerBurst := make(map[int]int)

	doneRecv := make(chan struct{})
	go func() {
		defer close(doneRecv)
		buf := make([]byte, 2048)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 24 {
				continue
			}
			flags := binary.BigEndian.Uint32(buf[4:8])
			if flags&common.FlagQoSBurst == 0 {
				continue
			}
			seq := int(binary.BigEndian.Uint32(buf[0:4]))
			burstIdx := int(binary.BigEndian.Uint32(buf[8:12]))
			dscpVal := int(binary.BigEndian.Uint32(buf[12:16]))
			id := binary.BigEndian.Uint64(buf[16:24])
			recvSeq := recvSeqPerBurst[burstIdx]
			recvSeqPerBurst[burstIdx] = recvSeq + 1
			echoed = append(echoed, common.PacketInfo{
				ID:         id,
				DSCP:       dscpVal,
				BurstIndex: burstIdx,
				SendSeq:    seq,
				RecvSeq:    recvSeq,
			})
			if len(echoed) >= totalToSend {
				return
			}
		}
	}()

	header := make([]byte, 24)
	uniq := uint64(time.Now().UnixNano())
	for b := 0; b < bursts; b++ {
		for i, dv := range dscpValues {
			uniq++
			binary.BigEndian.PutUint32(header[0:4], uint32(i))
			binary.BigEndian.PutUint32(header[4:8], common.FlagQoSBurst)
			binary.BigEndian.PutUint32(header[8:12], uint32(b))
			binary.BigEndian.PutUint32(header[12:16], uint32(dv))
			binary.BigEndian.PutUint64(header[16:24], uniq)
			if _, err := conn.Write(header); err != nil {
				t.Fatalf("send burst packet: %v", err)
			}
		}
	}

	uniq++
	binary.BigEndian.PutUint32(header[0:4], uint32(len(dscpValues)))
	binary.BigEndian.PutUint32(header[4:8], common.FlagQoSBurst)
	binary.BigEndian.PutUint32(header[8:12], 0)
	binary.BigEndian.PutUint32(header[12:16], 0xFFFFFFFF)
	binary.BigEndian.PutUint64(header[16:24], uniq)
	if _, err := conn.Write(header); err != nil {
		t.Fatalf("send malformed burst packet: %v", err)
	}

	select {
	case <-doneRecv:
	case <-time.After(5 * time.Second):
		t.Fatalf("only received %d/%d burst echoes", len(echoed), totalToSend)
	}

	control := make([]byte, common.UDPControlPacketLen)
	binary.BigEndian.PutUint32(control[0:4], uint32(totalToSend))
	binary.BigEndian.PutUint32(control[4:8], 1)
	binary.BigEndian.PutUint32(control[8:12], uint32(totalToSend))
	binary.BigEndian.PutUint32(control[12:16], 0)
	if _, err := conn.Write(control); err != nil {
		t.Fatalf("send control packet: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resultBuf := make([]byte, 65536)
	n, _, err := conn.ReadFromUDP(resultBuf)
	if err != nil {
		t.Fatalf("read result: %v", err)
	}

	var result common.TestResult
	if err := json.Unmarshal(resultBuf[:n], &result); err != nil {
		t.Fatalf("parse result: %v", err)
	}

	ordering, ok := result.QoSResults["ordering_server"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected ordering_server in QoSResults, got %v", result.QoSResults)
	}
	if int(ordering["total"].(float64)) != legitPackets {
		t.Errorf("ordering_server total = %v, want %d (the malformed-DSCP packet must be excluded from server stats)", ordering["total"], legitPackets)
	}

	if result.PacketsLost != 0 || result.PacketsReordered != 0 || result.PayloadCorrupted != 0 {
		t.Errorf("buckets = lost %d / reordered %d / payload %d, want 0/0/0 (burst reordering must not count)", result.PacketsLost, result.PacketsReordered, result.PayloadCorrupted)
	}

	stats := decodeBurstDSCPMatch(t, result)
	if len(stats) != len(dscpValues) {
		t.Errorf("dscp_match has %d entries, want %d (one per legitimate DSCP, none for the malformed value)", len(stats), len(dscpValues))
	}
	for _, st := range stats {
		if st.DSCP < 0 || st.DSCP > 63 {
			t.Errorf("dscp_match contains out-of-range DSCP %d (malformed header value must be excluded)", st.DSCP)
		}
	}

	sum := common.AnalyzeOrdering(echoed)
	if sum.Total != totalToSend {
		t.Errorf("AnalyzeOrdering total = %d, want %d", sum.Total, totalToSend)
	}
}

// cmsgAlignOf rounds n up to the control-message alignment for this platform.
func cmsgAlignOf(n int) int {
	salign := int(unsafe.Sizeof(uintptr(0)))
	switch runtime.GOOS {
	case "aix":
		salign = 1
	case "darwin", "ios", "illumos", "solaris":
		salign = 4
	case "netbsd", "openbsd":
		if runtime.GOARCH == "arm" {
			salign = 8
		}
	}
	if runtime.GOOS == "netbsd" && runtime.GOARCH == "arm64" {
		salign = 16
	}
	return (n + salign - 1) & ^(salign - 1)
}

// buildCmsg hand-assembles one ancillary-data element the way the kernel lays
// out recvmsg control data: a header with a native-width length field and
// int32 level/type, the payload, and trailing alignment padding. The bytes
// are built manually — no platform-specific marshalling helpers — so the
// fixture layout is explicit.
func buildCmsg(level, typ int, payload []byte) []byte {
	hdrLen := int(unsafe.Sizeof(syscall.Cmsghdr{}))
	lenWidth := int(unsafe.Sizeof(syscall.Cmsghdr{}.Len))
	buf := make([]byte, cmsgAlignOf(hdrLen)+cmsgAlignOf(len(payload)))

	// The length counts the padding between header and payload: 4 bytes on
	// the 64-bit BSDs, none on Linux.
	length := cmsgAlignOf(hdrLen) + len(payload)
	switch lenWidth {
	case 4:
		binary.NativeEndian.PutUint32(buf, uint32(length))
	case 8:
		binary.NativeEndian.PutUint64(buf, uint64(length))
	}
	binary.NativeEndian.PutUint32(buf[lenWidth:], uint32(level))
	binary.NativeEndian.PutUint32(buf[lenWidth+4:], uint32(typ))
	copy(buf[cmsgAlignOf(hdrLen):], payload)
	return buf
}

// cmsgInt32 encodes an int payload in native byte order, as used by the
// IPV6_TCLASS control message.
func cmsgInt32(v int) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, uint32(v))
	return b
}

// TestParseRecvTOS verifies the ancillary-data parsing for the per-packet
// wire DSCP: kernel-shaped cmsg bytes must yield the right DSCP, and every
// malformed shape must degrade to known=false without panicking.
func TestParseRecvTOS(t *testing.T) {
	cases := []struct {
		name      string
		oob       []byte
		network   string
		wantDSCP  int
		wantKnown bool
	}{
		{
			name: "udp4 cmsg with TOS 0x92 yields DSCP 36",

			oob:       buildCmsg(syscall.IPPROTO_IP, syscall.IP_TOS, []byte{0x92}),
			network:   "udp4",
			wantDSCP:  36,
			wantKnown: true,
		},
		{
			name: "udp4 cmsg with type 13 also yields DSCP 36",

			oob:       buildCmsg(syscall.IPPROTO_IP, ipRecvTOSLinux, []byte{0x92}),
			network:   "udp4",
			wantDSCP:  36,
			wantKnown: true,
		},
		{
			name: "udp6 cmsg with TCLASS 184 yields DSCP 46",

			oob:       buildCmsg(syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, cmsgInt32(46<<2)),
			network:   "udp6",
			wantDSCP:  46,
			wantKnown: true,
		},
		{
			name:      "empty oob is unknown",
			oob:       nil,
			network:   "udp4",
			wantDSCP:  0,
			wantKnown: false,
		},
		{
			name:      "truncated header is unknown",
			oob:       make([]byte, syscall.SizeofCmsghdr-1),
			network:   "udp4",
			wantDSCP:  0,
			wantKnown: false,
		},
		{
			name:      "cmsg with payload cut off is unknown",
			oob:       buildCmsg(syscall.IPPROTO_IP, ipRecvTOSLinux, []byte{0x92})[:int(unsafe.Sizeof(syscall.Cmsghdr{}))],
			network:   "udp4",
			wantDSCP:  0,
			wantKnown: false,
		},
		{
			name:      "cmsg with zero-length payload is unknown",
			oob:       buildCmsg(syscall.IPPROTO_IP, ipRecvTOSLinux, nil),
			network:   "udp4",
			wantDSCP:  0,
			wantKnown: false,
		},
		{
			name:      "wrong type is unknown",
			oob:       buildCmsg(syscall.IPPROTO_IP, syscall.IPV6_TCLASS, []byte{0x92}),
			network:   "udp4",
			wantDSCP:  0,
			wantKnown: false,
		},
		{
			name: "udp6 hint with IPv4-shaped cmsg yields DSCP 36 (dual-stack)",

			oob:       buildCmsg(syscall.IPPROTO_IP, syscall.IP_TOS, []byte{0x90}),
			network:   "udp6",
			wantDSCP:  36,
			wantKnown: true,
		},
		{
			name: "udp4 hint with IPv6-shaped TCLASS cmsg yields DSCP 46 (dual-stack)",

			oob:       buildCmsg(syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, cmsgInt32(46<<2)),
			network:   "udp4",
			wantDSCP:  46,
			wantKnown: true,
		},
		{
			name: "both families present with udp6 hint prefers v6 DSCP 46",

			oob:       append(buildCmsg(syscall.IPPROTO_IP, syscall.IP_TOS, []byte{36<<2 | 0x2}), buildCmsg(syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, cmsgInt32(46<<2))...),
			network:   "udp6",
			wantDSCP:  46,
			wantKnown: true,
		},
		{
			name: "both families present with udp4 hint prefers v4 DSCP 36",

			oob:       append(buildCmsg(syscall.IPPROTO_IP, syscall.IP_TOS, []byte{36<<2 | 0x2}), buildCmsg(syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, cmsgInt32(46<<2))...),
			network:   "udp4",
			wantDSCP:  36,
			wantKnown: true,
		},
		{
			name:      "neither family present is unknown",
			oob:       buildCmsg(0xFE, 1, cmsgInt32(36<<2)),
			network:   "udp4",
			wantDSCP:  0,
			wantKnown: false,
		},
		{
			name:      "garbage bytes do not panic and are unknown",
			oob:       []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
			network:   "udp4",
			wantDSCP:  0,
			wantKnown: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, known := parseRecvTOS(tc.oob, tc.network)
			if got != tc.wantDSCP || known != tc.wantKnown {
				t.Errorf("parseRecvTOS(%d oob bytes, %s) = (%d, %v), want (%d, %v)",
					len(tc.oob), tc.network, got, known, tc.wantDSCP, tc.wantKnown)
			}
		})
	}
}

// setTestSocketTOS stamps the test socket's outgoing datagrams with the given
// DSCP, mirroring pkg/client/dscp_unix.go (IP_TOS = dscp<<2 for udp4).
func setTestSocketTOS(conn *net.UDPConn, dscp int) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("failed to get raw connection: %w", err)
	}
	var setErr error
	if err := rawConn.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, dscp<<2)
	}); err != nil {
		return fmt.Errorf("failed to control raw connection: %w", err)
	}
	if setErr != nil {
		return fmt.Errorf("failed to set IP_TOS: %w", setErr)
	}
	return nil
}

// TestQoSBurstDSCPMatch verifies end to end that burst packets carry their
// wire DSCP through loopback and that the server reports per-DSCP match
// statistics: the kernel must report the same DSCP the header embedded, so
// every dscp_match entry must have Matched == Sent and Remarked == 0.
func TestQoSBurstDSCPMatch(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Skipf("could not start server: %v", err)
	}
	defer func() { _ = s.Stop() }()

	udpPort := s.GetUDPPort()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udpPort})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()

	if ipRecvTOSOption == 0 {
		t.Skipf("per-packet TOS reception is not implemented on %s", runtime.GOOS)
	}
	if err := s.enableRecvTOS(s.udpConn, s.udpNetworkName()); err != nil {
		t.Skipf("per-packet TOS reception not supported here: %v", err)
	}

	dscpValues := common.StandardPHBDSCPValues
	totalToSend := len(dscpValues)

	var echoed int
	doneRecv := make(chan struct{})
	go func() {
		defer close(doneRecv)
		buf := make([]byte, 2048)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 24 {
				continue
			}
			flags := binary.BigEndian.Uint32(buf[4:8])
			if flags&common.FlagQoSBurst == 0 {
				continue
			}
			echoed++
			if echoed >= totalToSend {
				return
			}
		}
	}()

	header := make([]byte, 24)
	uniq := uint64(time.Now().UnixNano())
	for i, dv := range dscpValues {
		uniq++

		if err := setTestSocketTOS(conn, dv); err != nil {
			t.Fatalf("set IP_TOS %d: %v", dv, err)
		}
		binary.BigEndian.PutUint32(header[0:4], uint32(i))
		binary.BigEndian.PutUint32(header[4:8], common.FlagQoSBurst)
		binary.BigEndian.PutUint32(header[8:12], 0)
		binary.BigEndian.PutUint32(header[12:16], uint32(dv))
		binary.BigEndian.PutUint64(header[16:24], uniq)
		if _, err := conn.Write(header); err != nil {
			t.Fatalf("send burst packet: %v", err)
		}
	}

	select {
	case <-doneRecv:
	case <-time.After(5 * time.Second):
		t.Fatalf("only received %d/%d burst echoes", echoed, totalToSend)
	}

	control := make([]byte, common.UDPControlPacketLen)
	binary.BigEndian.PutUint32(control[0:4], uint32(totalToSend))
	binary.BigEndian.PutUint32(control[4:8], 1)
	binary.BigEndian.PutUint32(control[8:12], uint32(totalToSend))
	binary.BigEndian.PutUint32(control[12:16], 0)
	if _, err := conn.Write(control); err != nil {
		t.Fatalf("send control packet: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resultBuf := make([]byte, 65536)
	n, _, err := conn.ReadFromUDP(resultBuf)
	if err != nil {
		t.Fatalf("read result: %v", err)
	}

	var result common.TestResult
	if err := json.Unmarshal(resultBuf[:n], &result); err != nil {
		t.Fatalf("parse result: %v", err)
	}

	if result.DSCPSent != -1 || result.DSCPReceived != -1 {
		t.Errorf("burst session must report DSCPSent/DSCPReceived = -1, got %d/%d",
			result.DSCPSent, result.DSCPReceived)
	}

	stats := decodeBurstDSCPMatch(t, result)

	if len(stats) != len(dscpValues) {
		t.Fatalf("dscp_match has %d entries, want %d", len(stats), len(dscpValues))
	}
	for i, st := range stats {
		if st.DSCP != dscpValues[i] {
			t.Errorf("dscp_match[%d].DSCP = %d, want %d (entries must be sorted ascending by DSCP)", i, st.DSCP, dscpValues[i])
		}

		if st.Matched+st.Unknown == 0 {
			t.Errorf("DSCP %d recorded no outcome (matched and unknown both zero)", st.DSCP)
		}
		if st.Remarked != 0 {
			t.Errorf("DSCP %d Remarked = %d, want 0 on loopback", st.DSCP, st.Remarked)
		}
	}
}
