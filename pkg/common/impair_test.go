package common

import "testing"

func TestParseImpairmentEmpty(t *testing.T) {
	cfg, err := ParseImpairment("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Enabled() {
		t.Fatalf("empty spec must not be enabled: %+v", cfg)
	}
}

func TestParseImpairmentAllTerms(t *testing.T) {
	cfg, err := ParseImpairment("loss=0.5%,delay=50ms,jitter=10ms,reorder=0.1%")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LossPct != 0.5 || cfg.DelayMs != 50 || cfg.JitterMs != 10 || cfg.ReorderPct != 0.1 {
		t.Fatalf("got %+v, want loss=0.5 delay=50 jitter=10 reorder=0.1", cfg)
	}
	if !cfg.Enabled() {
		t.Fatal("a spec with terms must be enabled")
	}
}

func TestParseImpairmentBarePercentAndMillis(t *testing.T) {
	cfg, err := ParseImpairment("loss=1,delay=25,jitter=5,reorder=2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LossPct != 1 || cfg.DelayMs != 25 || cfg.JitterMs != 5 || cfg.ReorderPct != 2 {
		t.Fatalf("got %+v, want loss=1 delay=25 jitter=5 reorder=2", cfg)
	}
}

func TestParseImpairmentDurationSuffixes(t *testing.T) {
	cfg, err := ParseImpairment("delay=0.05s,jitter=1s")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DelayMs != 50 || cfg.JitterMs != 1000 {
		t.Fatalf("got delay=%v jitter=%v, want 50/1000", cfg.DelayMs, cfg.JitterMs)
	}
}

func TestParseImpairmentRejectsBadInput(t *testing.T) {
	cases := []string{
		"loss",
		"loss=101",
		"loss=-1",
		"delay=-5ms",
		"delay=notanumber",
		"bogus=1",
	}
	for _, spec := range cases {
		if _, err := ParseImpairment(spec); err == nil {
			t.Errorf("ParseImpairment(%q) should have failed", spec)
		}
	}
}
