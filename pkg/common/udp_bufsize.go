package common

import (
	"errors"
	"fmt"
	"net"
	"runtime"
)

const (
	// UDPSocketBuffer is what a UDP test socket asks the kernel for in each
	// direction. High-rate traffic needs headroom between reads, and a fast
	// sender stays off its own back-pressure path.
	UDPSocketBuffer = 8 << 20
	// minUDPSocketBuffer is the least that SetUDPBuffers asks for.
	minUDPSocketBuffer = 256 << 10
)

// SetUDPBuffers asks for buffers of UDPSocketBuffer bytes. Linux and macOS
// cut a request down to their limit. FreeBSD refuses one above it, and conn
// would keep receiving into 42 KB and could not send a datagram of more than
// 9 KB, so what is refused is asked for again at half the size.
func SetUDPBuffers(conn *net.UDPConn) error {
	return errors.Join(largestBuffer(conn.SetReadBuffer), largestBuffer(conn.SetWriteBuffer))
}

func largestBuffer(set func(bytes int) error) error {
	var err error
	for size := UDPSocketBuffer; size >= minUDPSocketBuffer; size /= 2 {
		if err = set(size); err == nil {
			return nil
		}
	}
	return err
}

// SmallUDPBufferWarning is what to tell the user when conn's receive buffer
// is smaller than UDPSocketBuffer, and "" when it is not. Packets dropped in
// it would pass for loss on the path.
func SmallUDPBufferWarning(conn *net.UDPConn) string {
	size, ok := UDPReceiveBufferBytes(conn)
	if !ok || size >= UDPSocketBuffer {
		return ""
	}
	return fmt.Sprintf("UDP receive buffer is %d bytes, less than the %d requested: high-rate UDP tests can report loss that is this host dropping packets in its socket queue, not the network.%s",
		size, UDPSocketBuffer, raiseUDPBuffer(runtime.GOOS))
}

// raiseUDPBuffer says how to let a socket have UDPSocketBuffer bytes.
func raiseUDPBuffer(goos string) string {
	setting := ""
	switch goos {
	case "linux":
		setting = fmt.Sprintf("net.core.rmem_max=%d", UDPSocketBuffer)
	case "darwin":
		setting = fmt.Sprintf("kern.ipc.maxsockbuf=%d", UDPSocketBuffer)
	case "freebsd":
		// Its limit counts 256 bytes of overhead with every 2 KB.
		setting = fmt.Sprintf("kern.ipc.maxsockbuf=%d", UDPSocketBuffer/8*9)
	default:
		return ""
	}
	return " Raise it with: sysctl -w " + setting
}
