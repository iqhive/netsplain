//go:build bpfgen

// The compiled objects are committed, so a build needs no clang. The tag
// keeps GoReleaser's "go generate ./..." from rebuilding them with whatever
// compiler the runner has. After changing bpf/*, run:
//
//	go generate -tags bpfgen ./pkg/bpfmetrics

package bpfmetrics

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -target bpfel,bpfeb -cc clang -strip llvm-strip probes bpf/probes.c -- -O2 -Wall -Werror
