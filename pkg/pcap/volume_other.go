//go:build !linux && !darwin && !freebsd && !windows

package pcap

import "os"

// volumeRoom cannot tell how much room there is on a volume here.
func volumeRoom(string) (free int64, usable share, known bool) { return 0, share{}, false }

// isRemote cannot tell a network drive here.
func isRemote(*os.File) bool { return false }
