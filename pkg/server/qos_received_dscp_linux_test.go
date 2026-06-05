//go:build linux

package server

import (
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

// setClientSocketDSCP marks every datagram sent on conn with dscp (IP_TOS =
// dscp << 2), as the client's setDSCP does.
func setClientSocketDSCP(conn *net.UDPConn, dscp int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, dscp<<2)
	}); err != nil {
		return err
	}
	if setErr != nil {
		return fmt.Errorf("set IP_TOS: %w", setErr)
	}
	return nil
}

// Non-burst QoS detection must report the received packet's wire DSCP
// rather than the socket's outbound TOS.
func TestLegacyQoSReportsWireDSCP(t *testing.T) {
	s := startTestServer(t)
	conn := dialTestUDP(t, s)
	if err := setClientSocketDSCP(conn, 46); err != nil {
		t.Skipf("cannot set IP_TOS: %v", err)
	}
	sendUDPData(t, conn, 5)
	if _, err := conn.Write(controlPacket(5, 46)); err != nil {
		t.Fatal(err)
	}
	r := readResult(t, conn)
	if r.Type != common.QoSTest {
		t.Fatalf("Type = %s, want qos", r.Type)
	}
	if r.DSCPSent != 46 || r.DSCPReceived != 46 {
		t.Fatalf("DSCP sent/received = %d/%d, want 46/46", r.DSCPSent, r.DSCPReceived)
	}
	if r.DSCPRemarked {
		t.Fatal("an unchanged DSCP must not be reported as remarked")
	}
}
