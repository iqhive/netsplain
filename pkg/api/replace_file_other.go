//go:build !windows

package api

import "os"

// replaceFile renames src over dst, which a Unix rename does atomically
// whoever has dst open.
func replaceFile(src, dst string) error { return os.Rename(src, dst) }

// fileInUse is false: Unix lets any number of handles open, read and
// replace a file at once.
func fileInUse(error) bool { return false }
