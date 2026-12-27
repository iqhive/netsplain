package main

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// errStoppedByUser is why a test that was cut short has no result.
var errStoppedByUser = errors.New("stopped by the user")

// interruption is how soon a client run has been asked to end.
type interruption struct {
	// finish is closed once no further test may start.
	finish chan struct{}
	// ctx ends when the running test has to stop as well.
	ctx context.Context
}

// interrupted reports whether the run was asked to end at all.
func (in *interruption) interrupted() bool {
	select {
	case <-in.finish:
		return true
	default:
		return false
	}
}

// watchInterruption acts on the signals a client run gets, until the
// channel is closed. A first Ctrl-C lets the running test finish, so its
// result is not lost. A second one stops the test too, and so does SIGTERM
// at any time: whoever sends that will not wait for a test that may take an
// hour. release then hands signals back to the system, so one more ends the
// process at once, in case a test does not stop.
func watchInterruption(signals <-chan os.Signal, release func()) *interruption {
	in := &interruption{finish: make(chan struct{})}
	ctx, stop := context.WithCancelCause(context.Background())
	in.ctx = ctx
	go func() {
		s, ok := <-signals
		if !ok {
			return
		}
		close(in.finish)
		if s == os.Interrupt {
			fmt.Println("\nInterrupted: finishing the current test, then printing the results collected so far. Press Ctrl-C again to stop it now.")
			if _, ok = <-signals; !ok {
				return
			}
		}
		fmt.Println("\nStopping the current test and printing the results collected so far...")
		release()
		stop(errStoppedByUser)
	}()
	return in
}
