//go:build !linux

package client

import (
	"context"
	"errors"
	"net"

	"github.com/iqhive/netsplain/pkg/common"
)

// walkSupported reports whether this build can run the unprivileged SYN
// walk: it needs Linux's IP_RECVERR error queue on a connecting TCP socket.
func walkSupported() bool { return false }

// runSYNWalk is unavailable on this platform.
func runSYNWalk(ctx context.Context, dst net.IP, port int, payload []byte) ([]common.PathHop, int64, error) {
	return nil, 0, errors.New("needs Linux (IP_RECVERR on a connecting TCP socket)")
}
