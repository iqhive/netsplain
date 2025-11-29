# NetSplain Features

This document is the single source of truth for NetSplain features: current status, purpose, how they benefit users, and developer notes on how to build and verify them.

Status legend:
- COMPLETED: Implemented and available
- IN PROGRESS: Partially implemented or behind flags
- ROADMAP: Planned, not implemented

## Quick Status Table

| Feature | Status | Purpose | Key Files | Flags / API |
|---|---|---|---|---|
| TCP Throughput Testing | COMPLETED | Measure TCP throughput across sizes and parallelism | pkg/client, pkg/server, pkg/common | --tcp, --duration, --parallel, --tcp-buffer |
| TCP Fast Open (TFO) | COMPLETED | Reduce connection latency; compare vs normal TCP | pkg/client, pkg/server, pkg/api | --tcp-fastopen, --tls-fastopen, --mtu-hint |
| UDP Performance Testing | COMPLETED | Measure bandwidth, loss, jitter | pkg/client, pkg/server | --udp, --udp-packet, --udp-bandwidth |
| QUIC Protocol Testing | COMPLETED | Test HTTP/3 transport with TLS 1.3 | pkg/client, pkg/server | --quic, --duration |
| MTU Discovery | COMPLETED | Find optimal path MTU with MSS hinting | pkg/client, pkg/common, pkg/api | --mtu-discovery, --mtu-hint |
| Bufferbloat Testing | COMPLETED | Compare baseline vs under-load latency and jitter | pkg/client, pkg/common, pkg/api | --bufferbloat, --bb-duration, --bb-probe-hz, --bb-bandwidth, --bb-packet |
| QoS/DSCP Validation | COMPLETED | Verify DSCP marking/remarking and treatment | pkg/common, pkg/client, pkg/server, pkg/api | --qos, --qos-mode, --qos-dscp, --qos-bandwidth, --num-dscp-packets |
| IPv4/IPv6 Dual Stack | COMPLETED | Resolve and test both IP versions | pkg/config/config.go | --use-ipv6 |
| TLS/SSL | COMPLETED | Encrypt tests (TCP, QUIC) and TLS Fast Open | pkg/client, pkg/server, pkg/api | --use-tls, --tls-cert, --tls-key, --tls-session-resume |
| Result Export (JSON) | COMPLETED | Export machine-readable results | pkg/common, pkg/config | --json, --export-results |
| Configuration Management | COMPLETED | Rich config via cfggo, autosave | pkg/config/config.go | all flags, netsplain.json |
| REST API + Auth | COMPLETED | Programmatic control with API keys, rate limit, audit log | pkg/api/api.go, pkg/auth/auth.go | --api-address, --api-key, --api-rate-limit, --api-audit-log, --api-admin-key |
| Interactive CLI UI (TUI) | COMPLETED | Terminal UI for selecting and running tests with live progress | pkg/ui/ui.go | --cli-ui |
| PCAP Capture & Export | COMPLETED | Auto-filtered live capture and PCAP export with ring buffer | pkg/pcap/*.go | --pcap, --pcap-filter, --pcap-buffer-size, --pcap-max-size, --pcap-auto |
| Enhanced Display & Monitoring | COMPLETED | Real-time performance updates with interval stats | pkg/common | --enhanced-display, --monitoring-interval, --mode |
| DNS Testing | COMPLETED | Measure DNS query performance | pkg/api/api.go, pkg/client | --dns and related flags |
| HTTP Testing | COMPLETED | Measure HTTP(S) request performance | pkg/api/api.go, pkg/client | --http and related flags |
| CI/CD Cross-Platform | COMPLETED | Builds for Linux, Windows, macOS | .github/workflows, README | N/A |

## Detailed Feature Descriptions

### TCP Throughput Testing
- Purpose: Measure TCP throughput across small/medium/large transfers; tune buffers and parallel connections to find capacity and behavior under different conditions.
- Developer notes:
  - Areas: pkg/client (TCP execution), pkg/server (TCP listener), pkg/common for result types.
  - API: RunTCPTest in pkg/api/api.go.
  - Flags: --tcp, --duration, --parallel, --tcp-buffer.
  - Verification: Average throughput equals total bytes / total duration; median kept separate if present.

### TCP Fast Open (including TLS Fast Open)
- Purpose: Reduce time-to-first-byte by sending data with SYN; measure improvement vs traditional handshake.
- Developer notes:
  - Integrated via TCP test parameters; unified code paths for normal/TFO.
  - Flags: --tcp-fastopen, --tls-fastopen, --mtu-hint, --tls-session-resume.
  - Verification: Detect actual TFO usage vs fallback; compare latency.

### UDP Performance Testing
- Purpose: Measure bandwidth, loss, jitter for real-time profiles.
- Developer notes:
  - API: RunUDPTest in pkg/api/api.go.
  - Flags: --udp, --udp-packet, --udp-bandwidth.

### QUIC Protocol Testing
- Purpose: Measure HTTP/3 transport behavior.
- Developer notes:
  - Client/server QUIC implementations under pkg/client and pkg/server.
  - Flag: --quic.

### MTU Discovery
- Purpose: Discover path MTU; can feed hints into TCP tests.
- Developer notes:
  - API: DiscoverMTU in pkg/api/api.go.
  - Flags: --mtu-discovery, --mtu-hint.

### Bufferbloat Testing
- Purpose: Quantify latency increase under load, jitter, and loss.
- Developer notes:
  - Implementation under pkg/client and pkg/common; API method in pkg/api.
  - Flags: --bufferbloat, --bb-duration, --bb-probe-hz, --bb-bandwidth, --bb-packet.
  - Verification: Baseline vs loaded latency; per-interval min/max captured.
  - Output includes packet loss (%) for baseline and loaded phases (uplink/downlink when available).

### QoS/DSCP Validation
- Purpose: Validate DSCP marking delivery and detect remarking.
- Developer notes:
  - Client marking and server observation under pkg/client, pkg/server; common types in pkg/common; API method present.
  - Flags: --qos, --qos-mode, --qos-dscp, --qos-bandwidth, --num-dscp-packets.

### IPv4/IPv6 Dual Stack
- Purpose: Resolve hostnames to IPv4/IPv6 and test both.
- Developer notes:
  - Resolution logic: pkg/config/config.go.
  - Flag: --use-ipv6.

### TLS/SSL
- Purpose: Encrypt tests and support TLS Fast Open and session resumption.
- Developer notes:
  - TLS config via flags; QUIC uses TLS 1.3.
  - Flags: --use-tls, --tls-cert, --tls-key, --tls-verify-cert, --tls-session-resume.

### Result Export (JSON)
- Purpose: Integrations and automation via machine-readable output and file export.
- Developer notes:
  - Flags: --json, --export-results.

### Configuration Management
- Purpose: Unified cfggo-backed config with autosave and validation.
- Developer notes:
  - pkg/config/config.go; NewConfig and Validate paths.

### REST API and Authentication
- Purpose: Programmatic server control and test execution with API key security, rate limiting, and audit logging.
- Developer notes:
  - API server and handlers: pkg/api/api.go.
  - Auth: pkg/auth/auth.go (API keys, roles, rate limiter, audit logger).
  - Config: --api-address, --api-key (required to enable API), --api-rate-limit, --api-audit-log, --api-admin-key.
  - Verification: API does not listen unless api-key is set; endpoints enforce auth.

### Interactive CLI UI (TUI)
- Purpose: Run tests interactively in a terminal with progress updates and results.
- Developer notes:
  - pkg/ui/ui.go (Bubble Tea model, screens, progress messages).
  - Flag: --cli-ui.

### PCAP Capture & Export
- Purpose: Live capture during tests with automatic filter generation; write PCAP for post-analysis.
- Developer notes:
  - Core: pkg/pcap/pcap.go (ring buffer, write), pkg/pcap/pcap_linux.go (live capture, auto-filter).
  - Flags: --pcap, --pcap-filter, --pcap-buffer-size, --pcap-max-size, --pcap-auto.
  - Verification: Run tests with PCAP; open in Wireshark.

### Enhanced Display & Real-time Monitoring
- Purpose: Single-line real-time updates with per-interval min/max and accurate overall averages; terminal detection to avoid noisy output in non-TTY runs.
- Developer notes:
  - pkg/common display utilities; monitoring interval; auto/timed modes.
  - Flags: --enhanced-display, --monitoring-interval, --mode.

### DNS Testing
- Purpose: Measure DNS query performance serially and in parallel.
- Developer notes:
  - API: RunDNSTest in pkg/api/api.go.
  - Flags: DNS-related flags in CLI/config.

### HTTP Testing
- Purpose: Measure HTTP(S) request latency and throughput.
- Developer notes:
  - API: RunHTTPTest in pkg/api/api.go.
  - Flags: HTTP-related flags in CLI/config.

### CI/CD Cross-Platform
- Purpose: Automated builds for Linux, Windows, macOS.

---

## Proposed Roadmap Features

### Scheduled/Continuous Testing with Trend Storage
- Status: ROADMAP
- Purpose: Run periodic tests and store results for trends and SLO monitoring.
- Value: Detect regressions over time; supports alerts and capacity planning.
- Approach:
  - Storage backends: CSV/SQLite initially; optional InfluxDB/Prometheus exporters.
  - New flags: --schedule "5m", --store sqlite:///path.db, --export-prometheus.
  - API: /schedule/create, /schedule/list, /schedule/delete.
- Acceptance Criteria: Jobs persist; results queryable; exporters verified.

### Orchestrator Plugins (Kubernetes/Terraform)
- Status: ROADMAP
- Purpose: On-demand ephemeral agents across clusters/regions; run tests and collect results.
- Value: Multi-region testing, cloud-to-edge benchmarking.
- Approach: Helm chart; Terraform modules; API-first endpoints (/k8s/deploy|run|collect).
- Acceptance: Deploy, run, collect, destroy lifecycle automated.

### ML-based Anomaly Detection & Alerts
- Status: ROADMAP
- Purpose: Learn baseline for jitter/loss/RTT and alert on deviations.
- Value: Early detection of network degradations.
- Approach: Lightweight models (Holt-Winters); run offline; webhook/email/Slack outputs.
- Flags: --anomaly-alert --alert-webhook URL.
- Acceptance: Baseline training; alert thresholds; sample alerts.

### eBPF/XDP Inline Metrics (Linux-first)
- Status: ROADMAP
- Purpose: Kernel-level insights (RTT, retransmits, queueing delay, drop reasons).
- Value: Deeper diagnostics than userspace alone.
- Approach: eBPF collectors; graceful fallback on non-Linux; merge metrics into JSON.
- Flag: --use-bpf true.
- Acceptance: Metrics present when supported; fallbacks verified elsewhere.

### Impairment Injection (Portable netem-like)
- Status: ROADMAP
- Purpose: Emulate loss, delay, jitter, reordering to test app resilience.
- Value: Validate behavior under adverse conditions without OS-specific tooling.
- Flag: --impair loss=0.5%,delay=50ms,jitter=10ms.
- Acceptance: Impairments applied and measured.

### Public Reference Node Directory (Opt-in)
- Status: ROADMAP
- Purpose: Discover community/corporate nodes for comparative testing.
- Value: Broader benchmarking and collaboration.
- CLI: netsplain discover --location "Frankfurt".
- Acceptance: Directory lookup and selection flow.

### Web UI Dashboard
- Status: ROADMAP
- Purpose: Visual control and result visualization.
- Value: Ease of use for non-CLI users; team sharing.
- Approach: Nuxt.js (TypeScript) frontend; runtime.link/api backend; Google Cloud Run.
- Acceptance: Start tests, view live and historical results.

### PCAP Analytics Post-Processors
- Status: ROADMAP
- Purpose: Analyze PCAPs for retransmits, ECN behavior, TCP MSS clamping path (tracebox-like via TTL walk).
- Value: Rich diagnostics beyond raw captures.
- Approach: Modular analyzers sharing the pcap plugin interface; automatic filter generation tied to tests.
- Acceptance: JSON reports with actionable insights.

### Cross-Platform TCP Monitoring Abstraction
- Status: ROADMAP
- Purpose: Unify TCP_INFO and userspace fallbacks for non-Linux platforms.
- Value: Consistent metrics across OSes.
- Approach: Build tags; pcap analysis supplement; optional userspace TCP.
- Acceptance: Consistent JSON metric fields across OSes.

---

## How to Contribute

- Add or update feature sections here first; keep README concise and link to this file.
- Include:
  - Purpose and Value (PM)
  - Developer Notes (files, flags, APIs)
  - Verification and Acceptance Criteria
- Keep statuses accurate (COMPLETED, IN PROGRESS, ROADMAP).
