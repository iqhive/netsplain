package main

import (
	"os"
	"testing"
)

func TestPrintBanner(t *testing.T) {
	oldStdout := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w

	printBanner()

	w.Close()
	os.Stdout = oldStdout

}
