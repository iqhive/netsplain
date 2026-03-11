package client

import "errors"

// errDontFragmentUnsupported is returned by setDontFragment on platforms
// where the socket option is unavailable. MTU discovery treats it as fatal:
// without Don't-Fragment the kernel silently fragments oversize probes, so
// every size would appear to succeed and the "path MTU" would be meaningless.
var errDontFragmentUnsupported = errors.New("Don't-Fragment socket option is not supported on this platform")
