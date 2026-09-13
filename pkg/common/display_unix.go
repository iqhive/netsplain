//go:build unix

package common

import (
	"os"

	"golang.org/x/term"
)

// maxTerminalWidth bounds progress-line width while leaving room for
// rate, byte count, elapsed time and UDP loss. The bar has its own cap.
const maxTerminalWidth = 100

// fallbackTerminalWidth is assumed when the size cannot be read: it fits
// the classic 80-column terminal.
const fallbackTerminalWidth = 78

func isTerminal() bool {
	return term.IsTerminal(int(os.Stdout.Fd()))
}

// getTerminalWidth returns the terminal width in cells, capped at
// maxTerminalWidth.
func getTerminalWidth() int {
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || width <= 0 {
		return fallbackTerminalWidth
	}
	return min(width, maxTerminalWidth)
}

// progressRedraw returns the bytes that replace the progress line on
// screen with line: return to column 0, erase to end of line, draw.
// Every unix terminal honours "\033[K", so the previous width is unused.
func progressRedraw(line string, _, _ int) string {
	return "\r\033[K" + line
}

// progressClear returns the bytes that erase the progress line on screen.
func progressClear(int) string {
	return "\r\033[K"
}
