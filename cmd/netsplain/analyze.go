package main

import (
	"encoding/json"
	"fmt"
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
	err = json.NewEncoder(os.Stdout).Encode(inputs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
