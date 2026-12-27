package common

import (
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// FreeBSD refuses a buffer above its limit and leaves the socket as it was,
// so the largest size it grants has to be found.
func TestLargestBufferStepsDown(t *testing.T) {
	for _, tt := range []struct{ limit, want int }{
		{UDPSocketBuffer, UDPSocketBuffer},
		{UDPSocketBuffer - 1, UDPSocketBuffer / 2},
		{3 << 20, 2 << 20},
		{minUDPSocketBuffer, minUDPSocketBuffer},
		{minUDPSocketBuffer - 1, 0},
	} {
		got := 0
		err := largestBuffer(func(bytes int) error {
			if bytes > tt.limit {
				return syscall.ENOBUFS
			}
			got = bytes
			return nil
		})
		if got != tt.want || (err == nil) != (tt.want > 0) {
			t.Errorf("limit %d: buffer of %d bytes, %v; want %d", tt.limit, got, err, tt.want)
		}
	}
}

// Every system reports the size it granted in its own way, and has its own
// setting to raise.
func TestUDPBuffersOnThisHost(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := SetUDPBuffers(conn); err != nil {
		t.Fatal(err)
	}
	size, ok := UDPReceiveBufferBytes(conn)
	if !ok {
		t.Fatal("cannot read the receive buffer size")
	}
	t.Logf("receive buffer: %d bytes", size)
	if size > UDPSocketBuffer {
		t.Errorf("receive buffer of %d bytes, more than the %d requested", size, UDPSocketBuffer)
	}
	if runtime.GOOS == "windows" && size != UDPSocketBuffer {
		t.Errorf("receive buffer of %d bytes, want the %d that Windows grants", size, UDPSocketBuffer)
	}
	if warning := SmallUDPBufferWarning(conn); (warning != "") != (size < UDPSocketBuffer) {
		t.Errorf("warning for a buffer of %d bytes: %q", size, warning)
	}
	if _, err := conn.WriteTo(make([]byte, MaxUDPPacketSize), conn.LocalAddr()); err != nil {
		t.Errorf("sending the largest datagram: %v", err)
	}
}

func TestRaiseUDPBufferNamesTheSystemsSetting(t *testing.T) {
	for goos, want := range map[string]string{
		"linux":   "sysctl -w net.core.rmem_max=8388608",
		"darwin":  "sysctl -w kern.ipc.maxsockbuf=8388608",
		"freebsd": "sysctl -w kern.ipc.maxsockbuf=9437184",
		"windows": "",
	} {
		if got := raiseUDPBuffer(goos); !strings.HasSuffix(got, want) || (got == "") != (want == "") {
			t.Errorf("%s: %q, want %q", goos, got, want)
		}
	}
}
