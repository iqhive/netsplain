package server

import "syscall"

// Winsock reports a reset with its own codes, which the portable
// syscall.ECONNRESET and ECONNABORTED values do not match.
var platformAbortErrnos = []error{syscall.WSAECONNRESET, syscall.WSAECONNABORTED}
