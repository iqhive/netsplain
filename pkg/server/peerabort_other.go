//go:build !windows

package server

// On Unix the portable errno values in isPeerAbort cover every case.
var platformAbortErrnos []error
