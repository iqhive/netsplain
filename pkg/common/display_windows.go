//go:build windows

package common

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleScreenBufferInfo = kernel32.NewProc("GetConsoleScreenBufferInfo")
	procGetFileType                = kernel32.NewProc("GetFileType")
)

const (
	fileTypeChar = 0x0002
)

type consoleScreenBufferInfo struct {
	Size              coord
	CursorPosition    coord
	Attributes        uint16
	Window            smallRect
	MaximumWindowSize coord
}

type coord struct {
	X int16
	Y int16
}

type smallRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

func isTerminal() bool {
	fd := os.Stdout.Fd()

	fileType, _, _ := procGetFileType.Call(uintptr(fd))
	return fileType == fileTypeChar
}

func getTerminalWidth() int {
	fd := os.Stdout.Fd()

	var csbi consoleScreenBufferInfo
	ret, _, _ := procGetConsoleScreenBufferInfo.Call(uintptr(fd), uintptr(unsafe.Pointer(&csbi)))

	if ret == 0 {
		return 78
	}

	width := int(csbi.Window.Right - csbi.Window.Left + 1)
	if width <= 0 {
		return 78
	}

	if width > 78 {
		width = 78
	}

	return width
}
