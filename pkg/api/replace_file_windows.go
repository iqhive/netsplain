//go:build windows

package api

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// replaceFile renames src over dst. Windows refuses to replace a file
// another process has open (a reader, a backup tool, antivirus scanning
// it), with ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION, where a Unix
// rename always succeeds; the rename is retried for up to about a second
// before the error is returned.
func replaceFile(src, dst string) error {
	var err error
	for delay := 5 * time.Millisecond; ; delay *= 2 {
		if err = os.Rename(src, dst); err == nil || !fileInUse(err) || delay > 320*time.Millisecond {
			return err
		}
		time.Sleep(delay)
	}
}

// fileInUse reports whether err is Windows refusing a file another
// handle has open.
func fileInUse(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
