//go:build !unix

package pcap

import "os"

// ownedByCurrentUser cannot read a file owner portably here; the temp
// directory is per user on these platforms, so every file counts as ours.
func ownedByCurrentUser(os.FileInfo) bool { return true }

// processAlive cannot probe a process here; set liveness then rests on
// the index heartbeat alone.
func processAlive(int) (alive, known bool) { return false, false }
