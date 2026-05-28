package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
	"os"
	"time"
)

func runAnalyzePCAP(cfg *config.Config) int {
	inputs, err := analyze.ResolveInputs(cfg.AnalyzePCAP(), time.Time{}, time.Time{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	reports := make([]*common.PCAPAnalysis, 0, len(inputs))
	for _, in := range inputs {
		report, err := analyze.Analyze(context.Background(), in, analyze.Options{UseHostAddrs: true})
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
