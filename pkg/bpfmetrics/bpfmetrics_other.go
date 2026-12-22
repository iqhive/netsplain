//go:build !linux

package bpfmetrics

import "runtime"

type kernelState struct{}

func (c *Collector) attach(Config) string {
	return "eBPF collectors are Linux only, and this is " + runtime.GOOS
}

func (c *Collector) detach() {}
