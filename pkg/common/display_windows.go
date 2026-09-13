//go:build windows

package common

import (
	"os"
	"strings"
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

// maxTerminalWidth bounds progress-line width while leaving room for
// rate, byte count, elapsed time and UDP loss. The bar has its own cap.
const maxTerminalWidth = 100

// fallbackTerminalWidth is assumed when the size cannot be read: it fits
// the classic 80-column console.
const fallbackTerminalWidth = 78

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

// getTerminalWidth returns the console window width in cells, capped at
// maxTerminalWidth.
func getTerminalWidth() int {
	fd := os.Stdout.Fd()

	var csbi consoleScreenBufferInfo
	ret, _, _ := procGetConsoleScreenBufferInfo.Call(uintptr(fd), uintptr(unsafe.Pointer(&csbi)))
	if ret == 0 {
		return fallbackTerminalWidth
	}

	width := int(csbi.Window.Right - csbi.Window.Left + 1)
	if width <= 0 {
		return fallbackTerminalWidth
	}
	return min(width, maxTerminalWidth)
}

// progressRedraw returns the bytes that replace the progress line on
// screen (prevCells wide) with line (lineCells wide). The legacy console,
// and any console where the process has not enabled virtual terminal
// processing, prints "\033[K" literally instead of erasing, so the old
// line is blanked by padding the new one with spaces to the old width.
// That works on every Windows console without changing its mode.
func progressRedraw(line string, lineCells, prevCells int) string {
	return "\r" + line + strings.Repeat(" ", max(prevCells-lineCells, 0))
}

// progressClear returns the bytes that erase the progress line on screen
// (prevCells wide) and leave the cursor at column 0 for the next output.
func progressClear(prevCells int) string {
	return "\r" + strings.Repeat(" ", max(prevCells, 0)) + "\r"
}
