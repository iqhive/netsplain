package common

import (
	"os"
	"testing"
)

func TestTerminalWidthForPipe(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create test pipe: %v", err)
	}
	defer reader.Close()
	defer writer.Close()
	stdout := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = stdout }()
	if width := getTerminalWidth(); width != 78 {
		t.Fatalf("nonterminal width = %d, want 78", width)
	}
}
