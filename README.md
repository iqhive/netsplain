# NetSplain

NetSplain is a comprehensive command-line network performance analysis and benchmarking tool designed for network engineers, system administrators, and developers. It is was inspired by iperf, and provides detailed performance metrics across multiple protocols including TCP, UDP, and QUIC, so that complex network performance issues introduced by platforms such firewalls, DPI or network filtering platforms, can be measured.

## Overview

NetSplain operates in both server and client modes, enabling comprehensive network testing between endpoints. It measures performance characteristics including throughput, latency, jitter, packet loss, and connection statistics across different transfer sizes and protocols.

### Key Capabilities

- **Multi-protocol Testing**: TCP, UDP, QUIC, and MTU discovery
- **Dual-stack IPv4/IPv6 Support**: Automatic detection and separate performance measurements
- **Flexible Operation Modes**: Server/client architecture with REST API integration
- **Comprehensive Metrics**: Throughput, latency, jitter, and UDP packet loss split into three disjoint receiver-side buckets — never-arrived, out-of-order, and payload corruption (checksum mismatch)
- **Result Export**: Human-readable CLI output and JSON export for automation
- **TLS/SSL Encryption**: Secure testing with configurable certificates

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
# Basic server
netsplain --server

# Server with custom ports and TLS
netsplain --server --server-address 0.0.0.0 --tcp-port 5201 --udp-port 5201 --tls-port 5202 --quic-port 5202 --use-tls --tls-cert cert.pem --tls-key key.pem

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

# IPv4-only testing
netsplain --client 192.168.1.10 --use-ipv6 false --tcp --verbose
```

### Configuration Options

#### Network Configuration
- `--server` - Run in server mode (default: false)
- `--server-address` - Server bind address (default: "0.0.0.0")
- `--client` - Client mode server target (format: host:port or host). An explicit port overrides the default TCP and UDP ports (5201); `--tcp-port`/`--udp-port` set to non-default values take precedence.
- `--tcp-port` - TCP port (default: 5201)
- `--tls-port` - TCP port (default: 5202)
- `--udp-port` - UDP port (default: 5201)
- `--quic-port` - QUIC port (default: 5202); the server firewall must allow this port over UDP.
- `--use-ipv6` - Enable IPv6 testing (default: true)

#### Test Configuration
- `--mode` - Test mode: auto or timed (default: auto)
- `--auto-short-term-seconds` - Auto mode: X seconds window for recent performance (default: 3)
- `--auto-long-term-seconds` - Auto mode: Y seconds window for average baseline (default: 5)
- `--tcp` - Run TCP tests (default: true)
- In auto mode, TCP tests use --duration as an upper bound and exit early when throughput converges (the recent window is within 1% of the longer window, in either direction) based on the auto-short-term-seconds/auto-long-term-seconds windows. Timed mode ignores convergence and always runs for the full duration. UDP tests always run for the full duration: their send rate is fixed by --udp-bandwidth, so there is nothing to converge on.
- `--tcp-fastopen` - Run TCP Fast Open tests (default: false)
- `--tls-fastopen` - Run TLS with TCP Fast Open tests (default: false). Connects to the server's TLS port, so the server must be started with `--use-tls`.
- `--bufferbloat` - Run Bufferbloat test (default: false)
- `--use-tcp-fast-open` - Enable TCP Fast Open auto-detection and global usage (default: true). When enabled, a quick initial probe determines if TFO works between client and server; if successful, all subsequent TCP connections use Fast Open. When disabled, probing is skipped and TFO is not used.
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
- `--use-tls` - Enable TLS encryption (default: false)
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

#### Startup capability checks
When you run tests that include TCP, NetSplain performs a quick startup check to determine if TCP Fast Open (TFO) is usable. A one-line status is printed before bulk tests:
- Startup: TCP Fast Open available; will be used for TCP connections
- Startup: TCP Fast Open not available for this server; will not be used
- Startup: TCP Fast Open disabled by configuration (--use-tcp-fast-open=false)
- Startup: TCP Fast Open unsupported on this platform

You can control this behavior with `--use-tcp-fast-open` (default: true). If disabled, probing is skipped and TFO is not used.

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
  "api-address": "0.0.0.0:5200",
  "api-key": "",
  "json": false,
  "verbose": false
}
```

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
# Server with TLS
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

## Measurement Notes

- TCP throughput is reported from the bytes the server received over its receive window (the receiver's view, as iperf reports it). Bytes accepted by the local socket buffer but never delivered are not counted.
- The QUIC throughput test streams framed data continuously; the server acknowledges each frame and the reported latency/jitter is the per-frame round trip measured while the pipe is full (latency under load). Peers that do not support the streaming protocol are reported as incompatible.
- UDP data packets carry a send timestamp, from which the server derives RFC 3550 interarrival jitter for the UDP results table. Clock synchronisation is not required.
- The end-of-test UDP control packet is padded to 512 bytes; the server does not answer smaller control packets from an address it has received no data from, so it cannot be used as a traffic amplifier.
- Bufferbloat: `--bb-uplink`/`--bb-downlink` select the load phases (both flags unset means uplink). The headline loaded latency and bufferbloat figures are the worse of the two directions; per-direction figures and suitability verdicts are reported alongside. Probes that time out are counted as at-least-2-second samples rather than dropped, and the test waits for the queue to drain between phases.
- The REST API accepts both `snake_case` and `dashed-case` JSON keys, serves one test at a time (a second concurrent test request receives HTTP 409), rejects durations above 3600 s and payload sizes above 64 MiB, and audits every authenticated request with a key fingerprint rather than key material.
