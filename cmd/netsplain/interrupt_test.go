package main

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

func isDone(ch <-chan struct{}, within time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(within):
		return false
	}
}

// The first Ctrl-C lets the running test finish. Every signal after it, and
// SIGTERM from the start, ends the run sooner.
func TestInterruptionLadder(t *testing.T) {
	for _, tt := range []struct {
		name     string
		signals  []os.Signal
		finishes bool
		stops    bool
	}{
		{"no signal", nil, false, false},
		{"Ctrl-C", []os.Signal{os.Interrupt}, true, false},
		{"Ctrl-C twice", []os.Signal{os.Interrupt, os.Interrupt}, true, true},
		{"Ctrl-C, then SIGTERM", []os.Signal{os.Interrupt, syscall.SIGTERM}, true, true},
		{"SIGTERM", []os.Signal{syscall.SIGTERM}, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			signals := make(chan os.Signal, len(tt.signals)+1)
			for _, s := range tt.signals {
				signals <- s
			}
			released := make(chan struct{})
			in := watchInterruption(signals, func() { close(released) })
			defer close(signals)

			// Long for what has to happen, which ends the wait; short for
			// what must not.
			within := func(happens bool) time.Duration {
				if happens {
					return 10 * time.Second
				}
				return 100 * time.Millisecond
			}
			if got := isDone(in.finish, within(tt.finishes)); got != tt.finishes {
				t.Errorf("no further test starts: %v, want %v", got, tt.finishes)
			}
			if got := isDone(in.ctx.Done(), within(tt.stops)); got != tt.stops {
				t.Errorf("the running test is stopped: %v, want %v", got, tt.stops)
			}
			// Released, the next signal ends the process, whatever the test does.
			if got := isDone(released, within(tt.stops)); got != tt.stops {
				t.Errorf("signals are back to ending the process: %v, want %v", got, tt.stops)
			}
			if tt.stops && context.Cause(in.ctx) != errStoppedByUser {
				t.Errorf("cause %v, want %v", context.Cause(in.ctx), errStoppedByUser)
			}
			if in.interrupted() != tt.finishes {
				t.Errorf("interrupted() = %v, want %v", in.interrupted(), tt.finishes)
			}
		})
	}
}
