//go:build !linux || !cgo

package client

import (
	"errors"
	"net"
)

// openRaceCapture is unavailable in this build: the race timing needs a
// packet capture (libpcap through cgo, Linux).
func openRaceCapture(local, dst net.IP, port int) (raceCapture, error) {
	return nil, errors.New("this build has no packet capture (needs Linux with cgo and libpcap)")
}
