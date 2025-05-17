package main

import (
	"os"
	"testing"

	"github.com/iqhive/netsplain/pkg/common"
)

func TestPrintBanner(t *testing.T) {
	oldStdout := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w

	printBanner()

	w.Close()
	os.Stdout = oldStdout

}

func TestPrintTCPResult(t *testing.T) {
	oldStdout := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w

	result := &common.TestResult{
		Duration:         1.5,
		BytesSent:        1024 * 1024,
		MeanThroughput:   100.0,
		TimeToFirstByte:  10.0,
		Parallel:         2,
		MinThroughput:    90.0,
		MedianThroughput: 100.0,
		MaxThroughput:    110.0,
	}

	printTCPResult(result)

	w.Close()
	os.Stdout = oldStdout

}

func TestPrintUDPResult(t *testing.T) {
	oldStdout := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w

	result := &common.TestResult{
		Duration:        1.5,
		BytesSent:       1024 * 1024,
		MeanThroughput:  100.0,
		PacketsSent:     1000,
		PacketsReceived: 990,
		PacketLoss:      1.0,
		Corrupted:       2,
	}

	printUDPResult(result)

	w.Close()
	os.Stdout = oldStdout

}

func TestPrintQUICResult(t *testing.T) {
	oldStdout := os.Stdout
	_, w, _ := os.Pipe()
	os.Stdout = w

	result := &common.TestResult{
		Duration:        1.5,
		BytesSent:       1024 * 1024,
		MeanThroughput:  100.0,
		TimeToFirstByte: 10.0,
		MinLatency:      5.0,
		MeanLatency:     10.0,
		MedianLatency:   9.0,
		MaxLatency:      15.0,
		MinJitter:       1.0,
		MeanJitter:      2.0,
		MedianJitter:    1.5,
		MaxJitter:       3.0,
		JitterP95:       2.8,
		JitterP99:       2.9,
	}

	printQUICResult(result)

	w.Close()
	os.Stdout = oldStdout

}
