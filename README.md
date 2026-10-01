# NetSplain

<p align="center">
  <img src="docs/hero.svg" width="836" alt="Animated NetSplain terminal: hexadecimal wordmark, illustrative TCP throughput convergence, UDP loss split into missing, reordered and corrupted packets, a build command, and the IQ Hive logo.">
</p>

NetSplain is a comprehensive command-line network performance analysis and benchmarking tool designed for network engineers, system administrators, and developers. It is was inspired by iperf, and provides detailed performance metrics across multiple protocols including TCP, UDP, and QUIC, so that complex network performance issues introduced by platforms such firewalls, DPI or network filtering platforms, can be measured.

## Overview

NetSplain operates in both server and client modes, enabling comprehensive network testing between endpoints. It measures performance characteristics including throughput, latency, jitter, packet loss, and connection statistics across different transfer sizes and protocols.

### Key Capabilities

- **Multi-protocol Testing**: TCP, UDP, QUIC, and MTU discovery
- **Dual-stack IPv4/IPv6 Support**: Automatic detection and separate performance measurements
- **Flexible Operation Modes**: Server/client architecture with REST API integration
- **Comprehensive Metrics**: Throughput, latency, jitter, and UDP packet loss split into three disjoint receiver-side buckets — never-arrived, out-of-order, and payload corruption (checksum mismatch)
- **Result Export**: Human-readable CLI output and JSON export for automation
- **TLS/SSL Encryption**: Secure testing with configurable certificates; servers listen for TLS by default
- **TCP Fast Open diagnostics**: every TCP and TLS test dials with TCP Fast Open, reports per stream whether SYN data was used, flags connections that stall after the handshake, and investigates where on the path TFO breaks and how often
- **Congestion control reporting**: each throughput leg names the congestion control algorithm of its sender (the client's on upload, the server's on download), read from the socket where the OS allows it, in the console tables and the JSON

## Features

For up-to-date feature statuses, detailed descriptions, purpose, and developer notes, see the dedicated [FEATURES.md](FEATURES.md). This is the single source of truth for NetSplain features.

High-level categories:
- Core testing: TCP, UDP, QUIC, MTU discovery, Bufferbloat, QoS/DSCP validation
- Operation modes: Server/Client architecture, REST API with authentication, Interactive CLI UI
- Data and configuration: JSON export, PCAP capture/export, cfggo-based configuration with autosave
- Security and networking: TLS/SSL, IPv4/IPv6 dual stack
- CI/CD: Cross-platform builds and automated testing

## Command Line Reference

### Server Mode
```bash
# Basic server: TCP on 5201 and TLS on 5202 (self-signed certificate), both with TCP Fast Open
netsplain --server

# Server with custom ports and your own certificate; --use-tls makes the TLS listener required
netsplain --server --server-address 0.0.0.0 --tcp-port 5201 --udp-port 5201 --tls-port 5202 --quic-port 5202 --use-tls --tls-cert cert.pem --tls-key key.pem

# Server without the TLS listener
netsplain --server --tls-listener=false

# Server with API enabled
netsplain --server --api-address 0.0.0.0:5200 --api-key your-secret-key --verbose
```

### Client Mode
```bash
# Basic TCP test
netsplain --client 192.168.1.10:5201

# Comprehensive test suite
netsplain --client 192.168.1.10 --tcp --tcp-fastopen --tls-fastopen --udp --quic --mtu-discovery --qos --qos-mode full --parallel 4 --duration 30

# UDP performance test
netsplain --client 192.168.1.10 --udp --udp-bandwidth 1000 --udp-packet 1400 --duration 10

# QoS/DSCP validation tests
netsplain --client 192.168.1.10 --qos --qos-mode full --qos-bandwidth 100 --duration 15
netsplain --client 192.168.1.10 --qos --qos-mode specific --qos-dscp 46 --duration 10

# QUIC with result export
netsplain --client example.com --quic --export-results results.json --json

# TCP Fast Open performance testing
netsplain --client 192.168.1.10 --tcp-fastopen --mtu-hint 1450 --parallel 2 --duration 15

# TLS Fast Open with session resumption
netsplain --client 192.168.1.10 --tls-fastopen --tls-session-resume --duration 10

# Run every investigation (TCP Fast Open path, MSS clamp hop walk, DSCP map) even without a detected problem
netsplain --client 192.168.1.10 --tcp --investigate

# IPv4-only testing
netsplain --client 192.168.1.10 --use-ipv6 false --tcp --verbose
```

### Configuration Options

#### Network Configuration
- `--server` - Run in server mode (default: false)
- `--server-address` - Server bind address (default: "0.0.0.0")
- `--client` - Client mode server target (format: host:port or host). An explicit port overrides the default TCP and UDP ports (5201); `--tcp-port`/`--udp-port` set to non-default values take precedence.
- `--tcp-port` - TCP port (default: 5201)
- `--tls-port` - TLS-over-TCP port (default: 5202)
- `--udp-port` - UDP port (default: 5201)
- `--quic-port` - QUIC port (default: 5202); the server firewall must allow this port over UDP.
- `--use-ipv6` - Enable IPv6 testing (default: true)

#### Test Configuration
- `--mode` - Test mode: auto or timed (default: auto)
- `--auto-short-term-seconds` - Auto mode: X seconds window for recent performance (default: 3)
- `--auto-long-term-seconds` - Auto mode: Y seconds window for average baseline (default: 5)
- `--tcp` - Run TCP tests (default: false; with no test flag at all the default set runs, see `--all-tests`). The plain TCP test dials with TCP Fast Open (see `--use-tcp-fast-open`); with `--use-tls` it runs over TLS.
- `--all-tests` - With no test flag given, run the default set: MTU discovery, QoS, DNS, TCP Fast Open, TLS Fast Open (skipped with a message when the server has no TLS listener), UDP, QUIC, HTTP and bufferbloat (default: true)
- In auto mode, TCP tests use --duration as an upper bound and exit early when throughput converges (the recent window is within 1% of the longer window, in either direction) based on the auto-short-term-seconds/auto-long-term-seconds windows. Timed mode ignores convergence and always runs for the full duration. UDP tests always run for the full duration: their send rate is fixed by --udp-bandwidth, so there is nothing to converge on.
- `--tcp-fastopen` - Run TCP Fast Open tests (default: false)
- `--tls-fastopen` - Run TLS with TCP Fast Open tests (default: false). Connects to the server's TLS port, which servers open by default (`--tls-listener`). The default test set (no test flag given) includes this test too; against a server without a TLS listener (for example, `--tls-listener=false`) it is skipped with a message instead of failing. An explicit `--tls-fastopen` (or `--use-tls`) keeps the failure.
- `--bufferbloat` - Run Bufferbloat test (default: false)
- `--use-tcp-fast-open` - Use TCP Fast Open for every TCP and TLS test connection (`--tcp`, `--use-tls --tcp`, `--tcp-fastopen`, `--tls-fastopen`) when this host supports it (default: true). A startup probe checks each server address; a TFO problem the probe or the tests detect is reported and triggers the TCP Fast Open investigation. `false` disables TFO, its probe and its detection everywhere. See [TCP Fast Open diagnostics](#tcp-fast-open-diagnostics-and-investigations).
- `--investigate` - Run every investigation mode for each server address even when no problem was detected (default: false). Without it an investigation runs only when its problem detector fires. See [TCP Fast Open diagnostics](#tcp-fast-open-diagnostics-and-investigations).
- `--bb-duration` - Bufferbloat test duration in seconds (default: 10)
- `--bb-probe-hz` - Baseline/loaded probe rate in Hz (default: 5)
- `--bb-bandwidth` - Load bandwidth for UDP traffic in Mbps (default: 100)
- `--bb-packet` - Load packet size in bytes (default: 1200)
- Bufferbloat output now includes packet loss (%) for baseline and loaded phases (uplink/downlink when applicable).

- `--bb-uplink` - Run uplink phase (default: true)
- `--bb-downlink` - Run downlink phase (default: true)

- `--udp` - Run UDP tests (default: false)
  CLI and interactive runs first require a reply to a small UDP probe. If the server's UDP measurement port does not respond after three attempts, the UDP throughput group is skipped for that address instead of sending traffic for every test size. Other tests continue.
- `--quic` - Run QUIC tests (default: false)
- `--mtu-discovery` - Run MTU discovery (default: false). Probes are sent with Don't-Fragment set (Linux, macOS, FreeBSD, Windows); on other platforms discovery reports an error rather than a fabricated MTU.
- `--mtu-hint` - MTU hint for testing in bytes (0 = auto-detect from TCP MSS, default: 0)
- `--qos` - Run QoS/DSCP validation tests (default: false)
- `--parallel` - Parallel connections (default: 1)
- `--duration` - Test duration in seconds (default: 10)

#### Protocol-Specific Options
- `--tcp-buffer` - TCP socket buffer size in KB (default: 0 = kernel autotuning). A fixed size disables autotuning and caps each stream at roughly size/RTT, so only set it to reproduce a specific buffer configuration.
- `--udp-packet` - UDP packet size in bytes for the large UDP test (default: 1400, range 16-65507); the small/medium sizes use `--small-payload-size`/`--medium-payload-size` or their built-in defaults.
- `--udp-bandwidth` - UDP target bandwidth in Mbps (default: 1000)

#### QoS/DSCP Options
- `--qos-mode` - QoS test mode: disabled, default, specific, full (default: "disabled")
- `--qos-dscp` - Specific DSCP value to test (0-63, default: 0)
|- `--num-dscp-packets` - Number of DSCP bursts (each burst contains 8 DSCP packets) (default: 8)
- `--qos-bandwidth` - QoS test bandwidth in Mbps (default: 100)

#### Security Options
- `--use-tls` - Client: run the TCP test over TLS (to `--tls-port`), with TCP Fast Open like the plain TCP test. Server: make the TLS listener required, so the server refuses to start when it cannot open it (default: false)
- `--tls-listener` - Server: also listen for TLS-over-TCP tests on `--tls-port`, with TCP Fast Open and a self-signed in-memory certificate unless `--tls-cert`/`--tls-key` are given (default: true). If the port or certificate fails, the server warns and keeps serving TCP/UDP/QUIC, unless `--use-tls` is set
- `--tls-cert` - Path to TLS certificate file
- `--tls-key` - Path to TLS private key file
- `--tls-verify-cert` - Verify TLS certificates (default: false)
- `--tls-session-resume` - Enable TLS session resumption for Fast Open (default: true)
- `--api-key` - API key for HTTP API authentication

#### Output Options
- `--json` - Output results in JSON format (default: false)
- `--export-results` - Export results to JSON file
- `--verbose` - Enable verbose logging (default: false)

#### API Configuration
- `--api-address` - API server bind address (default: "0.0.0.0:5200")

## Roadmap

Roadmap details have moved to [FEATURES.md](FEATURES.md). Refer there for proposed features, value, approach, flags/APIs, and acceptance criteria.

## Installation

### Build from Source
```bash
git clone https://github.com/iqhive/netsplain.git
cd netsplain
go mod download
go build -o netsplain cmd/netsplain/main.go
```

### Development

Build and test with `make`:

| Target | Runs |
|---|---|
| `make test` | unit tests |
| `make test-cover` | unit tests with coverage |
| `make test-release` | the release suite (`-tags=release -race`: real servers, constrained paths) |
| `make build` | builds every package |
| `make bench` | benchmarks; output appended to `bench-results/bench.txt` |
| `make check` | `build`, `test` and `test-release` |

`PKGS=./pkg/client/...` narrows any of them.

Benchmark output is appended to `bench-results/bench.txt`.

## Quick Start

### 1. Start a Server
```bash
# Terminal 1: Start server
## Bufferbloat TCP auto-ramp (default)
- Protocol: TCP by default (override with --bb-proto udp)
- Uplink and optional downlink phases with auto-ramp: start at 4 threads and add 1 thread per second until per-second aggregate throughput plateaus within ±10% for 3 consecutive seconds. Hard cap at 32 threads.
- At-load latency is re-probed after ramp. Use --bb-downlink to include downlink phase.
- UDP path is unchanged and remains available with --bb-proto udp.

- Results now include directional metrics:
  - Latency: BaselineUplinkLatencyMs, BaselineDownlinkLatencyMs, LoadedUplinkLatencyMs, LoadedDownlinkLatencyMs
  - Throughput (per direction): AvgThroughputUplinkMbps, MaxThroughputUplinkMbps, AvgThroughputDownlinkMbps, MaxThroughputDownlinkMbps
  - Backward-compat fields remain populated (BaselineLatencyMs, DownlinkLoadedLatencyMs, Mean/Median/Max throughput).
netsplain --server --verbose

# Server with API enabled
## TCP MSS-aligned sending

NetSplain aligns TCP send chunk sizes and socket write buffers to the connection’s TCP MSS during TCP tests (including TCP Fast Open and TLS Fast Open). This reduces trailing non-full-size segments. No flags required; alignment is automatic and cross-platform with sensible fallbacks.

netsplain --server --api-address 0.0.0.0:5200 --api-key test-key-123
```

### 2. Run Client Tests
```bash
# Terminal 2: Basic TCP test
netsplain --client localhost:5201

# Comprehensive test suite with Fast Open
netsplain --client localhost --tcp --tcp-fastopen --tls-fastopen --udp --quic --mtu-discovery --export-results results.json

# Performance testing with custom parameters
netsplain --client localhost --tcp --parallel 8 --duration 60 --tcp-buffer 512
```

#### TCP Fast Open readiness
Before the first TCP or TLS test of each address the CLI prints one line from the TCP Fast Open probe (two short connections to the TCP port, cached and reused by the tests):

```
TCP Fast Open: client on (sysctl 3); server ready (protocol 1, sysctl 3, TFO on TCP+TLS listeners); cookie granted; SYN data accepted
TCP Fast Open: client on (sysctl 3); older netsplain server (no readiness info); cookie granted; SYN data accepted
TCP Fast Open: disabled (--use-tcp-fast-open=false)
TCP Fast Open: unsupported on this platform (windows); TCP and TLS tests run without it
```

Host-configuration problems (this host's or the server's `net.ipv4.tcp_fastopen` lacking the client/server bit) follow as warnings with the fix, e.g. `sysctl -w net.ipv4.tcp_fastopen=3`. When the probe saw SYN data dropped (not acknowledged, or the SYN retransmitted) the TCP/TLS tests dial without TFO for that server, so no stream pays a SYN retransmission timeout.

`RunTestsWithRequest` callers (the API's full test) still get the one-line startup status:
- Startup: TCP Fast Open available; will be used for TCP connections
- Startup: TCP Fast Open not available for this server; will not be used
- Startup: TCP Fast Open disabled by configuration (--use-tcp-fast-open=false)
- Startup: TCP Fast Open unsupported on this platform

You can turn TCP Fast Open off with `--use-tcp-fast-open=false`.

A second line, from the same probe, gives both hosts' congestion control configuration (the tables then show what each leg's socket actually used, see [Congestion control reporting](#congestion-control-reporting)):

```
Congestion control: client cubic (host default; available reno cubic); server bbr (host default; available reno cubic bbr)
Congestion control: client cubic (host default; available reno cubic); server unknown (older netsplain server)
```

### 3. API Usage
```bash
# Start server via API
curl -X POST http://localhost:5200/api/server/start \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"address": "0.0.0.0", "tcp_port": 5201, "tls_port": 5202, "udp_port": 5201, "quic_port": 5202}'

# Run TCP test via API
curl -X POST http://localhost:5200/api/test/tcp \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "localhost", "server_tcp_port": 5201, "size": "large", "duration": 10}'

# Run TCP Fast Open test via API
curl -X POST http://localhost:5200/api/test/tcp_fastopen \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "localhost", "server_tcp_port": 5201, "size": "large", "duration": 10, "mtu_hint": 1450}'

# Run TLS Fast Open test via API
curl -X POST http://localhost:5200/api/test/tls_fastopen \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "localhost", "server_tcp_port": 5201, "size": "medium", "duration": 10, "tls_verify_cert": false, "tls_session_resume": true}'

# Run a TCP test without TCP Fast Open (TFO is on by default for TCP and TLS tests)
curl -X POST http://localhost:5200/api/test/tcp \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "localhost", "server_tcp_port": 5201, "size": "large", "duration": 10, "no_fast_open": true}'

# Full test with investigations: "auto" runs one only for a detected problem, "all" runs every mode (default "off")
curl -X POST http://localhost:5200/api/test/full \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "localhost", "server_tcp_port": 5201, "duration": 5, "investigate": "auto"}'

# Investigate a server on demand; answers {"problems": [...], "investigations": [...]}
curl -X POST http://localhost:5200/api/investigate \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "203.0.113.10", "server_tcp_port": 5201, "server_tls_port": 5202, "modes": ["tfo-path"], "budget_seconds": 120}'

# Run QoS test via API
curl -X POST http://localhost:5200/api/test/qos \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "localhost", "server_udp_port": 5202, "mode": "specific", "dscp": 46, "duration": 10, "bandwidth": 100}'
```

## Configuration File

NetSplain supports configuration via `netsplain.json`:

```json
{
  "server": false,
  "server-address": "0.0.0.0",
  "tcp-port": 5201,
  "tls-port": 5202,
  "udp-port": 5201,
  "quic-port": 5202,
  "client": "",
  "duration": 10,
  "parallel": 1,
  "tcp": true,
  "udp": false,
  "quic": false,
  "mtu-discovery": false,
  "qos": false,
  "qos-mode": "disabled",
  "qos-dscp": 0,
  "qos-bandwidth": 100,
  "use-ipv6": true,
  "use-tls": false,
  "tls-listener": true,
  "use-tcp-fast-open": true,
  "investigate": false,
  "api-address": "0.0.0.0:5200",
  "api-key": "",
  "json": false,
  "verbose": false
}
```

The keys are the flag names. The file is optional and read from the working directory; command-line flags override it.

## TCP Fast Open diagnostics and investigations

TCP Fast Open (TFO) lets a client put its first request in the SYN. It is not TLS-only: NetSplain's plain TCP test and its TLS TCP test both dial with TFO by default (the JSON request, or the TLS ClientHello, rides in the SYN), next to the dedicated `--tcp-fastopen`/`--tls-fastopen` tests. That makes every TCP run a TFO measurement too, which matters because middleboxes that mishandle TFO break real traffic in ways ordinary tests never see.

**Per-stream status.** Each TCP/TLS result carries the kernel's view of every stream (`tcp_streams[]` in the JSON: `syn_data`, `fast_open_client_fail`, `ready_ms`, `early_response`, the client's TCP_INFO at the end of the upload and, from a server that reports socket diagnostics, the server's view of the same connection: its TCP_INFO, its TFO verdict and its host counters). The tables gain a `Fast Open` row only when a stream tried TFO:

```
│ Fast Open                │                used 1/1 │                       - │
```

Values: `used k/n` (the kernel confirmed SYN data on k of n streams), `not used (cookie-unavailable) 0/n` (first contact, or no cookie ever comes back), `STALLED s/n` (the upload collapsed after a TFO handshake: repeated retransmission timeouts, cwnd pinned at 2), `n/a (platform)`. The enhanced view (`--enhanced-display`) adds a per-stream table. Stalled streams are flagged, not hidden or re-run.

**Detected problems.** After each address's tests, cheap detectors read what the tests already collected (no extra traffic) and the results print after the summary under `DETECTED PROBLEMS`:
- host configuration, fix hint only: `client-disabled`, `server-disabled`;
- path problems, which trigger the investigation: `cookie-never-granted`, `syn-data-dropped`, `kernel-blackhole`, `stall-after-handshake` (TFO streams stalled while plain streams did not, or no plain stream ran for comparison).

**Investigations.** An investigation sends its own probe traffic, so it runs only when a path problem was detected, or for every mode with `--investigate`; each runs at most once per address, within a 2-minute budget per address, and Ctrl-C stops it. Results print under `INVESTIGATIONS`:
- `tfo-path`: how often TFO fails (randomised TFO vs plain trials with a Wilson 95% interval and a Fisher test), which mechanism (early server response, SYN data dropped, option stripped), where on the path (TTL-limited probes, the server's view, and with root a packet-capture race timing), whether it sticks to a flow, and what to fix;
- `mss-clamp` and `dscp-map` (forced with `--investigate` only): the MSS clamp hop walk and the full 64-value DSCP map.

An illustrative TFO investigation excerpt using synthetic measurements:

```
TCP Fast Open: client on (sysctl 3); older netsplain server (no readiness info); cookie granted; SYN data accepted
...
│ Fast Open                │                STALLED 1/4 │
...
[CRITICAL] 203.0.113.50  TCP Fast Open uploads stalled after the handshake: 1 of 4 TFO streams
    collapsed to repeated timeouts (no plain streams ran for comparison)
    - stream 3 (tcp, request in SYN, early response): 0.5 Mbps, 30% retransmitted, 5 RTOs, cwnd
      2/ssthresh 2
    -> investigating (tfo-path)
...
TCP Fast Open path investigation  203.0.113.50:5201  [completed, 12.0 s, 8.0 MB]
  How often:    TFO, request in SYN           50.0%  [37.7-62.3%]     30/60
                plain TCP                      0.0%  [0.0-11.4%]       0/30  p < 0.001
                TFO, 40 B in SYN (split)       0.0%  [0.0-16.1%]       0/20
                TFO, handshake ACK held back 100.0%  [72.2-100.0%]     10/10
  Where:        between this host and hop 1 (192.0.2.1), inclusive [handshake-ACK TTL test]
  Flows:        per-connection
  Mechanism:    early-response-race
```

A mode that cannot run here (platform, privileges, missing server capabilities) is reported as skipped with the reason. Problems and investigations are listed in `problems[]` and `investigations[]` of `--json` and `--export-results`; they are not tests, so they change neither `Total tests completed` nor the exit status. The TUI shows them as `Problems` and `Investigations` sections.

**API.** `/api/test/tcp`, `/api/test/full` and scheduled jobs accept `no_fast_open` (keep the streams off TFO); `/api/test/full` and scheduled TCP jobs accept `investigate` (`off`, the default, `auto` or `all`), and `POST /api/investigate` runs investigations on demand. `POST /api/server/start` opens the TLS listener unless `use_tls` or `tls_listener` is explicitly `false`.

**Limitations.**
- TFO client support is Linux-only (TCP_FASTOPEN_CONNECT, TCP_INFO); other platforms show `n/a (platform)` and skip `tfo-path`. Server readiness sysctls are read on Linux only.
- The location of a faulty device is inferred from TTL-limited probes and timing, not verified on the device; a firewall on the client's own host bridge cannot be told apart from the first-hop router without the privileged timing.
- The stall is a race between the server's first response and the client's handshake ACK, so its rate depends on how fast the server answers and how loaded the client is: rates are always reported with their confidence interval, and a faster server changes them. TLS-TFO rarely loses this race (the server's first flight comes late), so the TLS arm may show 0% while plain-TCP TFO fails.
- Server-assisted evidence requires diagnostic replies; without them each trial costs about 1 s.
- With TFO on by default, scheduled TCP jobs and API TCP tests use it too. Behind a middlebox that mishandles TFO a share of single-stream results can collapse below 1 Mbps; they are flagged `STALLED`, not hidden, so anomaly baselines may shift. Set `no_fast_open: true` per job to disable Fast Open for that job.
- A server starting with the TLS listener generates one RSA-2048 key, shared with QUIC; use `--tls-listener=false` to skip it.

## Congestion control reporting

Congestion control only governs the sender, so each throughput leg reports the algorithm of its own sender: the **Up** column is the client's socket, the **Down** column the server's. The TCP, TCP Fast Open, TLS Fast Open and QUIC tables gain a `Congestion Control` row, and the bufferbloat table a `Load Congestion Control` row (TCP/TLS or QUIC load only):

```
│ TCP Send Buffer (KB)     │          2560 (OS default) │      4096 (server default) │
│ Congestion Control       │             cubic (client) │               bbr (server) │
...
Congestion control: Up = client's sender, Down = server's
```

A footnote under the table explains any cell that needs it: `?` values, `mixed` legs (the streams of a `--parallel` run disagreed; the counts are listed), `unknown` values, and the QUIC library behind a QUIC cell.

How each value is learnt (`source` in the JSON):

| Source | Meaning | Where |
|---|---|---|
| `socket` | Read from the measuring socket with `getsockopt(TCP_CONGESTION)`; sees per-route, BPF and `setsockopt` overrides | Linux, FreeBSD (TCP and TLS) |
| `system-default` | The host's configured default; shown as `cubic?` | macOS (`net.inet.tcp.use_newreno`, `l4s` sysctls) |
| `inferred` | No query exists; derived from the OS build or the library version; shown with `?` | Windows (CUBIC from build 16299), QUIC downloads from older servers |
| `library` | Fixed by the QUIC library at a reviewed version | QUIC (quic-go: NewReno) |
| `unknown` | Nothing to go on; `detail` says why | other platforms, older servers |

- **QUIC** libraries do not expose their controller. NetSplain reads the linked quic-go version from the binary's build info and looks it up in a reviewed table (the reviewed quic-go versions hard-code NewReno). A version outside the table is reported as `inferred`.
- **Older servers** send no congestion control. TCP and TLS downloads then read `unknown (old server)`, a QUIC download `newreno? (server)` (inferred), even when the server really runs bbr.
- **Bufferbloat**: a UDP load has no congestion control (NetSplain paces it) and reports none.
- The per-address line before the TCP tests gives both hosts' configuration (see [TCP Fast Open readiness](#tcp-fast-open-readiness)); a server's probe reply carries it as `server-info.congestion`.

JSON (`--json`, `--export-results`, the API): `congestion_control` on each leg (the top-level result is the upload, `download` the download), the raw per-stream names in `tcp_streams[].congestion_control` and `tcp_streams[].server.congestion_control`, and `bb_congestion_uplink` / `bb_congestion_downlink` on a bufferbloat result:

```json
"congestion_control": {"algorithm": "cubic", "side": "client", "source": "socket"},
"download": {
  "congestion_control": {"side": "server", "source": "unknown", "detail": "older server"}
}
```

Limitations: macOS and Windows have no per-socket query, so their values are host defaults or inferences (an L4S/Prague or LEDBAT connection on macOS, or a Datacenter/DCTCP template on Windows, is not visible). Linux defaults are per network namespace, which is why the socket read is what each leg reports. QUIC values come from the library version, not a runtime query; there is no cwnd or state reporting (quic-go's qlog tracer would cost 10-15% of QUIC throughput). Trend CSV stores (`--store`) do not record congestion control.

## Examples

### Network Performance Baseline
```bash
# Establish baseline performance between two hosts
netsplain --client production-server.example.com --tcp --tcp-fastopen --udp --parallel 4 --duration 30 --export-results baseline.json

# TCP Fast Open latency optimization testing
netsplain --client production-server.example.com --tcp-fastopen --tls-fastopen --mtu-hint 1450 --duration 15 --export-results fastopen-baseline.json
```

### IPv6 Performance Comparison
```bash
# Test both IPv4 and IPv6 performance
netsplain --client dual-stack-server.example.com --tcp --use-ipv6 true --verbose
```

### Secure Testing with TLS
```bash
# Server with your own certificate (the TLS listener is on by default; --use-tls makes it required)
netsplain --server --use-tls --tls-cert server.crt --tls-key server.key

# Client with TLS
netsplain --client secure-server.example.com --tcp --quic --use-tls
```

### QoS/DSCP Policy Validation
```bash
# Full QoS validation testing all major DSCP values
netsplain --client qos-server.example.com --qos --qos-mode full --export-results qos-compliance.json

# Test specific DSCP value (EF - Expedited Forwarding)
netsplain --client firewall.example.com --qos --qos-mode specific --qos-dscp 46 --verbose

# Default QoS sampling with regular traffic
netsplain --client router.example.com --qos --qos-mode default --tcp --udp
```

### Automated Testing
```bash
# JSON output for automation
netsplain --client test-server --tcp --udp --qos --qos-mode full --json --export-results "results-$(date +%Y%m%d-%H%M%S).json"
```

## Exit Codes

- `0` - every selected test produced a result
- `1` - no test produced a result (or a configuration error)
- `2` - some selected tests failed; the failures are listed under `errors` in the JSON output and export
- `130` - the run was interrupted with Ctrl-C; the results collected so far are still printed and exported

Detected problems and investigations never change the exit status.

## Measurement Notes

- TCP throughput is reported from the bytes the server received over its receive window (the receiver's view, as iperf reports it). Bytes accepted by the local socket buffer but never delivered are not counted.
- The QUIC throughput test streams framed data continuously; the server acknowledges each frame and the reported latency/jitter is the per-frame round trip measured while the pipe is full (latency under load). Peers that do not support the streaming protocol are reported as incompatible.
- UDP data packets carry a send timestamp, from which the server derives RFC 3550 interarrival jitter for the UDP results table. Clock synchronisation is not required.
- The end-of-test UDP control packet is padded to 512 bytes; the server does not answer smaller control packets from an address it has received no data from, so it cannot be used as a traffic amplifier.
- Bufferbloat: `--bb-uplink`/`--bb-downlink` select the load phases (both flags unset means uplink). The headline loaded latency and bufferbloat figures are the worse of the two directions; per-direction figures and suitability verdicts are reported alongside. Probes that time out are counted as at-least-2-second samples rather than dropped, and the test waits for the queue to drain between phases.
- The REST API accepts both `snake_case` and `dashed-case` JSON keys, serves one test at a time (a second concurrent test request receives HTTP 409), rejects durations above 3600 s and payload sizes above 64 MiB, and audits every authenticated request with a key fingerprint rather than key material.
