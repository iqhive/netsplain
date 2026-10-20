package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"os"
)

func runAnalyzePCAP(cfg *config.Config) int {
	from, to, err := cfg.AnalyzePCAPWindow()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	local, err := cfg.AnalyzePCAPLocalAddrs()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	inputs, err := analyze.ResolveInputs(cfg.AnalyzePCAP(), from, to)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	reports := make([]*common.PCAPAnalysis, 0, len(inputs))
	for _, in := range inputs {
		report, err := analyze.Analyze(context.Background(), in, analyze.Options{From: from, To: to, LocalAddrs: local, UseHostAddrs: true})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		reports = append(reports, report)
	}
	err = json.NewEncoder(os.Stdout).Encode(reports)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
