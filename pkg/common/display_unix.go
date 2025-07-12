//go:build unix

package common

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	tiocgwinsz = 0x5413
)

func isTerminal() bool {
	fd := int(os.Stdout.Fd())

	var stat syscall.Stat_t
	err := syscall.Fstat(fd, &stat)
	if err != nil {
		return false
	}

	return (stat.Mode & syscall.S_IFMT) == syscall.S_IFCHR
}

func getTerminalWidth() int {
	type winsize struct {
		Row    uint16
		Col    uint16
		Xpixel uint16
		Ypixel uint16
	}

	ws := &winsize{}

	_, _, err := syscall.Syscall(syscall.SYS_IOCTL,
		uintptr(os.Stdout.Fd()),
		tiocgwinsz,
		uintptr(unsafe.Pointer(ws)))

	if err != 0 {
		return 78
	}

	if ws.Col == 0 {
		return 78
	}

	width := int(ws.Col)
	if width > 78 {
		width = 78
	}

	return width
}
