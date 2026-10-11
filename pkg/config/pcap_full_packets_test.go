package config

import (
	"flag"
	"io"
	"testing"

	"github.com/iqhive/cfggo"
	"github.com/iqhive/netsplain/pkg/common"
)

// --pcap-full-packets parses from the command line, reaches the client and
// server through common.PCAPFullPacketsConfig and is off by default, so
// every capture records headers only unless it is set.
func TestPCAPFullPacketsFlag(t *testing.T) {
	var _ common.PCAPFullPacketsConfig = (*Config)(nil)

	parse := func(args ...string) *Config {
		t.Helper()
		fs := flag.NewFlagSet("netsplain", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfg := &Config{}
		if err := cfg.Init(cfg, cfggo.WithoutEnv(), cfggo.WithFlagSet(fs)); err != nil {
			t.Fatalf("Init: %v", err)
		}
		if err := fs.Parse(args); err != nil {
			t.Fatalf("Parse(%q): %v", args, err)
		}
		return cfg
	}

	if parse().RequestPCAPFullPackets() {
		t.Fatal("--pcap-full-packets must default to off")
	}
	if !parse("--pcap-full-packets").RequestPCAPFullPackets() {
		t.Fatal("--pcap-full-packets did not turn whole-packet capture on")
	}
	if parse("--pcap-full-packets=false").RequestPCAPFullPackets() {
		t.Fatal("--pcap-full-packets=false read as on")
	}
	if !newInitConfig(t, map[string]interface{}{"pcap-full-packets": true}).RequestPCAPFullPackets() {
		t.Fatal("pcap-full-packets in the config file did not turn whole-packet capture on")
	}
	if (&Config{}).RequestPCAPFullPackets() {
		t.Fatal("an unbound accessor must read as off")
	}
}
