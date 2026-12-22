GO ?= go
PKGS ?= ./...
BENCH_RESULTS ?= bench-results

.PHONY: hero hero-svg hero-check test test-cover test-release build bench check bpfcheck
hero:
	env GOWORK=off $(GO) -C examples/hero run .

hero-svg:
	env GOWORK=off $(GO) -C examples/hero run . -svg ../../docs/hero.svg

hero-check: ## Check fixtures and generated hero freshness
	env GOWORK=off $(GO) -C examples/hero test ./...

test: ## Unit tests
	$(GO) test $(PKGS)

test-cover: ## Unit tests with coverage
	$(GO) test -v -coverprofile=coverage.out $(PKGS)
	$(GO) tool cover -func=coverage.out

test-release: ## Release suite with race detection
	$(GO) test -tags=release -race $(PKGS)

build: ## Build every package
	$(GO) build $(PKGS)

bench: SHELL := bash
bench: ## Benchmarks; results in BENCH_RESULTS
	@mkdir -p $(BENCH_RESULTS)
	set -o pipefail; \
	$(GO) test -p 1 -run '^$$' -bench . -benchmem $(PKGS) \
	  2>&1 | tee -a $(BENCH_RESULTS)/bench.txt

check: ## Build, unit tests and release suite
	$(MAKE) build
	$(MAKE) test
	$(MAKE) test-release

# bpfcheck says whether this host can run the eBPF kernel tests; see
# tools/bpfcheck/bpfcheck.c. CI runs it before them.
CC ?= cc
tools/bpfcheck/bpfcheck: tools/bpfcheck/bpfcheck.c
	$(CC) -O2 -Wall -Wextra -Werror -o $@ $<

bpfcheck: tools/bpfcheck/bpfcheck ## Build the eBPF availability check
