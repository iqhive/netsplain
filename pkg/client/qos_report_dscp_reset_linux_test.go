//go:build linux

package client

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// TestRunQoSBurstResetsDSCPBeforeControlPacket requires DSCP 0 for the
// control packet so the result exchange is independent of policing of the
// tested class.
func TestRunQoSBurstResetsDSCPBeforeControlPacket(t *testing.T) {
	tosAfterControl := make(chan int, 1)

	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()

	rawConn, err := srv.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 13, 1)
	}); err != nil {
		t.Fatalf("rawConn.Control: %v", err)
	}
	if sockErr != nil {
		t.Skipf("IP_RECVTOS unavailable: %v", sockErr)
	}

	go func() {
		buf := make([]byte, 2048)
		oob := make([]byte, 64)
		for {
			_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, oobn, _, addr, err := srv.ReadMsgUDP(buf, oob)
			if err != nil {
				return
			}
			if n < 8 {
				continue
			}
			flags := binary.BigEndian.Uint32(buf[4:8])
			if flags&1 != 0 {
				tosAfterControl <- readTOSFromOOB(oob[:oobn])
				resp, _ := json.Marshal(common.TestResult{PacketsReceived: 1})
				_, _ = srv.WriteToUDP(resp, addr)
				return
			}

			_, _ = srv.WriteToUDP(buf[:n], addr)
		}
	}()

	c := &Client{}
	testReq := &common.TestRequest{
		ServerAddr:     "127.0.0.1",
		ServerUDPPort:  srv.LocalAddr().(*net.UDPAddr).Port,
		NumDSCPPackets: 1,
	}

	out, err := c.runQoSBurst(testReq, []int{46})
	if err != nil {
		t.Fatalf("runQoSBurst: %v", err)
	}
	if out["server_report"] != common.ServerReportOK && out["server_report"] != common.ServerReportMissingMatch {
		t.Logf("server_report = %v", out["server_report"])
	}

	select {
	case tos := <-tosAfterControl:
		if tos != 0 {
			t.Errorf("control packet wire TOS = %d, want 0 (socket kept the last tested DSCP)", tos)
		}
	case <-time.After(3 * time.Second):
		t.Error("server never received a control packet")
	}
}

// readTOSFromOOB extracts the wire DSCP from receiver ancillary data, using the
// kernel's real cmsg shape: on Linux the TOS cmsg arrives with type IP_TOS (1),
// carried at level IPPROTO_IP, one byte payload.
func readTOSFromOOB(oob []byte) int {
	if len(oob) == 0 {
		return -1
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return -1
	}
	for _, m := range msgs {
		if m.Header.Level == syscall.IPPROTO_IP &&
			(m.Header.Type == syscall.IP_TOS || m.Header.Type == 13) && len(m.Data) >= 1 {
			return (int(m.Data[0]) >> 2) & 0x3F
		}
		if m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == syscall.IPV6_TCLASS && len(m.Data) >= 4 {
			return (int(binary.NativeEndian.Uint32(m.Data[:4])) >> 2) & 0x3F
		}
	}
	return -1
}
