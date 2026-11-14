//go:build linux || darwin || freebsd

package server

import "golang.org/x/sys/unix"

// ipRecvTOSOption is IP_RECVTOS, which asks the kernel for each IPv4
// datagram's TOS byte as a cmsg: 13 on Linux, 27 on macOS, 68 on FreeBSD.
// macOS and FreeBSD deliver the cmsg with this type, Linux with IP_TOS.
const ipRecvTOSOption = unix.IP_RECVTOS
