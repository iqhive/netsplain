package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestCheckUDPReachability(t *testing.T) {
	for _, scenario := range []string{"reply", "lost first probe", "no reply", "invalid reply"} {
		t.Run(scenario, func(t *testing.T) {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			var probes, data atomic.Int32
			go func() {
				buf := make([]byte, 2048)
				for {
					n, addr, err := conn.ReadFromUDP(buf)
					if err != nil {
						return
					}
					if n < 8 || binary.BigEndian.Uint32(buf[4:8]) != common.FlagUDPMTUProbe {
						data.Add(1)
						continue
					}
					count := probes.Add(1)
					if scenario == "no reply" || (scenario == "lost first probe" && count == 1) {
						continue
					}
					response := []byte{0, 0, 0, 1}
					if scenario == "invalid reply" {
						response = []byte{1}
					}
					_, _ = conn.WriteToUDP(response, addr)
				}
			}()
			port := conn.LocalAddr().(*net.UDPAddr).Port
			c := NewClient("127.0.0.1", 0, 0, port, 0, 0, "", false, false, false, false, false, nil)
			err = c.CheckUDPReachability()
			wantError := scenario == "no reply" || scenario == "invalid reply"
			if (err != nil) != wantError {
				t.Fatalf("CheckUDPReachability() = %v, want error: %v", err, wantError)
			}
			wantProbes := int32(1)
			switch {
			case scenario == "lost first probe":
				wantProbes = 2

			case scenario == "no reply":
				wantProbes = mtuProbeAttempts
				if !errors.Is(err, errProbeTimeout) {
					t.Fatalf("timeout cause lost: %v", err)
				}
			}
			if probes.Load() != wantProbes || data.Load() != 0 {
				t.Fatalf("sent %d probes and %d data packets, want %d probes only", probes.Load(), data.Load(), wantProbes)
			}
		})
	}
}

func TestCheckUDPReachabilityCancellation(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := NewClient("127.0.0.1", 0, 0, conn.LocalAddr().(*net.UDPAddr).Port, 0, 0, "", false, false, false, false, false, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.SetContext(ctx)
	go func() {
		buf := make([]byte, 2048)
		_, _, _ = conn.ReadFromUDP(buf)
		cancel()
	}()
	start := time.Now()
	if err := c.CheckUDPReachability(); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("probe did not promptly observe cancellation")
	}
}
