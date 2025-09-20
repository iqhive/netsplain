# NetSplain

NetSplain is a comprehensive command-line network performance analysis and benchmarking tool designed for network engineers, system administrators, and developers. It is was inspired by iperf, and provides detailed performance metrics across multiple protocols including TCP, UDP, and QUIC, so that complex network performance issues introduced by platforms such firewalls, DPI or network filtering platforms, can be measured.

## Overview

NetSplain operates in both server and client modes, enabling comprehensive network testing between endpoints. It measures performance characteristics including throughput, latency, jitter, packet loss, and connection statistics across different transfer sizes and protocols.

### Key Capabilities

- **Multi-protocol Testing**: TCP, UDP, QUIC, and MTU discovery
- **Dual-stack IPv4/IPv6 Support**: Automatic detection and separate performance measurements
- **Flexible Operation Modes**: Server/client architecture with REST API integration
- **Comprehensive Metrics**: Throughput, latency, jitter, packet loss, and corruption statistics
- **Result Export**: Human-readable CLI output and JSON export for automation
- **TLS/SSL Encryption**: Secure testing with configurable certificates

## Features

### Core Testing Capabilities

#### TCP Throughput Testing (Status: complete)
- **Transfer Sizes**: Small (1KB), Medium (64KB), Large (1MB) transfers
- **Connection Modes**: Single and multi-threaded (parallel) connections
- **Metrics**: Min/mean/median/max throughput, time-to-first-byte, latency
- **Configuration**: Adjustable test duration, buffer size, and parallelism
- **CLI Usage**: `--tcp --parallel 4 --duration 30 --tcp_buffer 256`

#### TCP Fast Open Testing (Status: complete)
- **Protocol Enhancement**: RFC 7413 TCP Fast Open for reduced connection latency
- **Platform Support**: Linux native implementation with graceful fallbacks on other platforms
- **TLS Integration**: Fast Open with TLS 1.3 including 0-RTT and 1-RTT session resumption
- **MTU Optimization**: Intelligent MTU discovery with hinting from TCP MSS+40 bytes
- **Success Detection**: Validates actual Fast Open usage vs. standard 3-way handshake
- **Cross-Platform**: Userspace fallback implementation when kernel support unavailable
- **CLI Usage**: `--tcp_fastopen --tls_fastopen --mtu_hint 1450`

#### UDP Performance Testing (Status: complete)
- **Packet Sizes**: Small (64B), Medium (512B), Large (1400B) packets
- **Metrics**: Throughput, packet loss, corruption statistics, delay analysis
- **Rate Control**: Configurable target bandwidth and packet transmission rates
- **CLI Usage**: `--udp --udp_bandwidth 1000 --udp_packet 1400`

#### QUIC Protocol Testing (Status: complete)
- **Modern Protocol**: HTTP/3 underlying transport with TLS 1.3 encryption
- **Advanced Metrics**: Latency, jitter (min/mean/median/max), 95th/99th percentile statistics
- **Transfer Sizes**: Small, medium, and large data transfers
- **CLI Usage**: `--quic --duration 10`

#### MTU Discovery (Status: complete)
- **Algorithm**: Binary search for optimal Maximum Transmission Unit
- **Intelligent Hinting**: Uses TCP MSS+40 bytes as starting point for faster discovery
- **Bidirectional**: Tests path MTU in both directions
- **Fast Open Integration**: Specialized MTU testing for TCP Fast Open connections
- **Interface Detection**: Automatically detects interface MTU as upper bound
- **CLI Usage**: `--mtu_discovery --mtu_hint 1450`

#### Bufferbloat Testing (Status: complete)
- Measures baseline latency vs. latency under load to compute bufferbloat
- Metrics: baseline/loaded latency, bufferbloat delta, jitter (min/mean/median/max, p95/p99), mean throughput, packet loss
- Suitability summary: Web, Audio calls, Video conferencing, 4K streaming, and Gaming
- CLI Usage:
  - Enable: `--bufferbloat`
  - Options: `--bb_duration 15 --bb_probe_hz 5 --bb_bandwidth 100 --bb_packet 1200`
- Example:
  - `netsplain --client 192.168.1.10 --bufferbloat --bb_bandwidth 100 --bb_duration 15`

#### QoS/DSCP Validation Testing (Status: complete)
- **Four Test Modes**: Disabled (default), default sampling, specific DSCP, full validation
- **DSCP Marking**: Tags packets with specific DSCP values (0-63) and validates delivery
- **Remarking Detection**: Detects when DSCP values are modified by network devices
- **Major DSCP Values**: Tests CS0(0), CS1(8), CS2(16), CS3(24), CS4(32), CS5(40), EF(46), CS6(48)
- **Cross-Platform**: Works on Linux, Windows, and macOS with graceful fallbacks
- **Policy Compliance**: Exports detailed QoS policy compliance results in JSON
- **CLI Usage**: `--qos --qos_mode full` or `--qos --qos_mode specific --qos_dscp 46`

### Network and Security Features

#### IPv4/IPv6 Dual-Stack Support (Status: complete)
- **Automatic Detection**: Resolves hostnames to both IPv4 and IPv6 addresses
- **Graceful Fallback**: No IPv6 requirement - works without local IPv6 support
- **Separate Metrics**: Independent performance measurements for each IP version
- **Smart Routing**: Uses IPv6 when available with default route
- **CLI Usage**: `--use_ipv6 true` (default) or `--use_ipv6 false`

#### TLS/SSL Encryption (Status: complete)
- **Protocol Support**: TLS 1.2+ for TCP connections, TLS 1.3 for QUIC
- **Certificate Management**: Custom certificate/key files or auto-generated certificates
- **Secure Testing**: End-to-end encrypted performance measurements
- **CLI Usage**: `--use_tls --tls_cert cert.pem --tls_key key.pem`

### Operation Modes

#### Server/Client Architecture (Status: complete)
- **Server Mode**: Multi-protocol listener (TCP, UDP, QUIC) with concurrent handling
- **Client Mode**: Initiates tests against specified servers
- **Port Configuration**: Separate configurable ports for each protocol
- **CLI Usage**:
  - Server: `--server --server_address 0.0.0.0 --tcp_port 5201`
  - Client: `--client 192.168.1.10:5201`

#### REST API Integration (Status: complete)
- **HTTP Endpoints**: Start/stop server, execute tests, retrieve results
- **Authentication**: API key-based security with X-API-Key header
- **JSON Interface**: All operations available via HTTP with JSON payloads
- **API Usage**: `--api_address 0.0.0.0:5200 --api_key your-secret-key`

### Data and Configuration

#### Result Export and Reporting (Status: complete)
- **CLI Output**: Human-readable formatted tables with performance metrics
- **JSON Export**: Machine-parseable results for automation and analysis
- **File Export**: Save results to custom filenames with directory creation
- **CLI Usage**: `--json --export_results /path/to/results.json`

#### Configuration Management (Status: complete)
- **Multiple Sources**: CLI flags, JSON config file (`netsplain.json`), environment variables
- **Persistent Settings**: Auto-save configuration changes to file
- **Validation**: Input validation with helpful error messages
- **CLI Usage**: All options available as `--flag_name value` format

#### Development and CI/CD (Status: complete)
- **Cross-Platform Builds**: Automated builds for Linux, Windows, macOS
- **Testing Pipeline**: Comprehensive unit tests, integration tests, IPv6 tests
- **Quality Assurance**: Automated linting, testing, and security checks

## Command Line Reference

### Server Mode
```bash
# Basic server
netsplain --server

# Server with custom ports and TLS
netsplain --server --server_address 0.0.0.0 --tcp_port 5201 --udp_port 5202 --quic_port 5203 --use_tls --tls_cert cert.pem --tls_key key.pem

# Server with API enabled
netsplain --server --api_address 0.0.0.0:5200 --api_key your-secret-key --verbose
```

### Client Mode
```bash
# Basic TCP test
netsplain --client 192.168.1.10:5201

# Comprehensive test suite
netsplain --client 192.168.1.10 --tcp --tcp_fastopen --tls_fastopen --udp --quic --mtu_discovery --qos --qos_mode full --parallel 4 --duration 30

# UDP performance test
netsplain --client 192.168.1.10 --udp --udp_bandwidth 1000 --udp_packet 1400 --duration 10

# QoS/DSCP validation tests
netsplain --client 192.168.1.10 --qos --qos_mode full --qos_bandwidth 100 --duration 15
netsplain --client 192.168.1.10 --qos --qos_mode specific --qos_dscp 46 --duration 10

# QUIC with result export
netsplain --client example.com --quic --export_results results.json --json

# TCP Fast Open performance testing
netsplain --client 192.168.1.10 --tcp_fastopen --mtu_hint 1450 --parallel 2 --duration 15

# TLS Fast Open with session resumption
netsplain --client 192.168.1.10 --tls_fastopen --tls_session_resume --duration 10

# IPv4-only testing
netsplain --client 192.168.1.10 --use_ipv6 false --tcp --verbose
```

### Configuration Options

#### Network Configuration
- `--server` - Run in server mode (default: false)
- `--server_address` - Server bind address (default: "0.0.0.0")
- `--client` - Client mode server target (format: host:port or host)
- `--tcp_port` - TCP port (default: 5201)
- `--udp_port` - UDP port (default: 5202)
- `--quic_port` - QUIC port (default: 5203)
- `--use_ipv6` - Enable IPv6 testing (default: true)

#### Test Configuration
- `--tcp` - Run TCP tests (default: true)
- `--tcp_fastopen` - Run TCP Fast Open tests (default: false)
- `--tls_fastopen` - Run TLS with TCP Fast Open tests (default: false)
- `--bufferbloat` - Run Bufferbloat test (default: false)
- `--bb_duration` - Bufferbloat test duration in seconds (default: 10)
- `--bb_probe_hz` - Baseline/loaded probe rate in Hz (default: 5)
- `--bb_bandwidth` - Load bandwidth for UDP traffic in Mbps (default: 100)
- `--bb_packet` - Load packet size in bytes (default: 1200)

- `--udp` - Run UDP tests (default: false)
- `--quic` - Run QUIC tests (default: false)
- `--mtu_discovery` - Run MTU discovery (default: false)
- `--mtu_hint` - MTU hint for testing in bytes (0 = auto-detect from TCP MSS, default: 0)
- `--qos` - Run QoS/DSCP validation tests (default: false)
- `--parallel` - Parallel connections (default: 1)
- `--duration` - Test duration in seconds (default: 10)

#### Protocol-Specific Options
- `--tcp_buffer` - TCP buffer size in KB (default: 128)
- `--udp_packet` - UDP packet size in bytes (default: 1400)
- `--udp_bandwidth` - UDP target bandwidth in Mbps (default: 1000)

#### QoS/DSCP Options
- `--qos_mode` - QoS test mode: disabled, default, specific, full (default: "disabled")
- `--qos_dscp` - Specific DSCP value to test (0-63, default: 0)
- `--qos_bandwidth` - QoS test bandwidth in Mbps (default: 100)

#### Security Options
- `--use_tls` - Enable TLS encryption (default: false)
- `--tls_cert` - Path to TLS certificate file
- `--tls_key` - Path to TLS private key file
- `--tls_verify_cert` - Verify TLS certificates (default: false)
- `--tls_session_resume` - Enable TLS session resumption for Fast Open (default: true)
- `--api_key` - API key for HTTP API authentication

#### Output Options
- `--json` - Output results in JSON format (default: false)
- `--export_results` - Export results to JSON file
- `--verbose` - Enable verbose logging (default: false)

#### API Configuration
- `--api_address` - API server bind address (default: "0.0.0.0:5200")

### API access controls

The API supports role-based access, per-client request limits, and audit logging.

## Roadmap Features

### Recently Completed
- **QoS / DSCP Validation Mode** - Tag generated packets with specific DSCP/PCP values and verify whether they arrive unchanged, are remarked, or experience preferential treatment (Status: complete)

### Planned Enhancements

#### Smart Auto-Tuning & Recommendations (Status: planned)
- During (or after) a test, NetSplain analyses kernel TCP parameters, NIC off-loads, queue lengths, and buffer sizes on both ends and emits concrete "sysctl / ethtool" suggestions to reach the measured line-rate
- CLI flag: `--auto_tune` or API endpoint `/advice`
- Helps users turn raw metrics into actionable performance improvements

#### Layer-7 Application Profiles (Synthetic Workloads) (Status: planned)
- Simulate realistic traffic patterns for web browsing, bulk HTTPS, VoIP (RTP), video streaming, or gaming
- Lets engineers measure "quality-of-experience" under DPI or QoS devices, not just raw throughput
- CLI: `--profile http|voip|video --concurrency 50`

#### Integrated Packet Capture & PCAP Export (Status: planned)
- While a test runs, NetSplain can mirror frames to a ring-buffer using libpcap / AF_PACKET / XDP and write a filtered PCAP file that aligns frame timestamps with test phases
- CLI: `--pcap /tmp/capture.pcap --pcap_filter "tcp port 5201"`
- Great for deep-dive debugging without requiring tcpdump to be pre-installed

#### Adaptive Traffic Shaping / Impairment Injection (Status: planned)
- Client can intentionally vary bandwidth, induce delay, jitter, reorder, or drop packets to emulate congested or lossy links (think "tc netem" but portable and cross-platform)
- Useful for validating application resilience or SD-WAN fail-over
- CLI: `--impair loss=0.5%,delay=50ms,jitter=10ms`

#### BPF/XDP-Powered Inline Metrics (Status: planned)
- For Linux servers, attach eBPF programs to collect per-flow RTT, retransmits, queueing delay, and kernel drop reasons with near-zero overhead
- Results merged into NetSplain's JSON output
- Option: `--use_bpf true` (falls back gracefully on unsupported OS)

#### Interactive Curses-Based TUI ("ncurseplain") (Status: planned)
- A full-screen terminal UI that shows live throughput graphs, per-stream stats, and colored alerts without needing a browser
- Works over SSH in low-bandwidth environments
- CLI: `netsplain top` or `netsplain --tui`

#### Cloud & Container Orchestrator Plugins (Status: planned)
- Helm chart for Kubernetes and Terraform module for AWS/GCP/Azure that spin up ephemeral NetSplain agents, run tests across pods / regions, then auto-destroy
- API first design: `/k8s/deploy`, `/k8s/run`, `/k8s/collect`

#### Public Reference Node Directory (Opt-In) (Status: planned)
- A hosted service listing volunteer or corporate NetSplain servers world-wide
- CLI: `netsplain discover --location "Frankfurt"` to retrieve reachable endpoints for benchmarking against the Internet "edge"
- Encourages community collaboration and produces broader comparative data

#### Machine-Learning Anomaly Detection & Alerting (Status: planned)
- When scheduled or continuous tests are running, NetSplain learns a baseline and raises alerts (webhook / e-mail / Slack) when jitter, loss, or RTT deviates beyond an adaptive threshold
- Requires a lightweight embedded model (e.g., Holt-Winters or Facebook Prophet) so it can run offline
- Config: `--anomaly_alert --alert_webhook https://hooks.example.com/net`

### Planned features
- **Web UI Dashboard** - Real-time visualization and control interface (Status: planned)
- **Scheduled Testing** - Automated testing with result storage and trending (Status: planned)
- **Export Formats** - CSV, InfluxDB, Prometheus integration (Status: planned)
- **Test Profiles** - Save/load custom configuration profiles (Status: planned)
- **Distributed Testing** - Mesh topology, multi-hop testing, cluster coordination (Status: planned)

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
netsplain --server --verbose

# Server with API enabled
netsplain --server --api_address 0.0.0.0:5200 --api_key test-key-123
```

### 2. Run Client Tests
```bash
# Terminal 2: Basic TCP test
netsplain --client localhost:5201

# Comprehensive test suite with Fast Open
netsplain --client localhost --tcp --tcp_fastopen --tls_fastopen --udp --quic --mtu_discovery --export_results results.json

# Performance testing with custom parameters
netsplain --client localhost --tcp --parallel 8 --duration 60 --tcp_buffer 512
```

### 3. API Usage
```bash
# Start server via API
curl -X POST http://localhost:5200/api/server/start \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"address": "0.0.0.0", "tcp_port": 5201, "udp_port": 5202, "quic_port": 5203}'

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
  "server_address": "0.0.0.0",
  "tcp_port": 5201,
  "udp_port": 5202,
  "quic_port": 5203,
  "client": "",
  "duration": 10,
  "parallel": 1,
  "tcp": true,
  "udp": false,
  "quic": false,
  "mtu_discovery": false,
  "qos": false,
  "qos_mode": "disabled",
  "qos_dscp": 0,
  "qos_bandwidth": 100,
  "use_ipv6": true,
  "use_tls": false,
  "api_address": "0.0.0.0:5200",
  "api_key": "",
  "json": false,
  "verbose": false
}
```

## Examples

### Network Performance Baseline
```bash
# Establish baseline performance between two hosts
netsplain --client production-server.example.com --tcp --tcp_fastopen --udp --parallel 4 --duration 30 --export_results baseline.json

# TCP Fast Open latency optimization testing
netsplain --client production-server.example.com --tcp_fastopen --tls_fastopen --mtu_hint 1450 --duration 15 --export_results fastopen-baseline.json
```

### IPv6 Performance Comparison
```bash
# Test both IPv4 and IPv6 performance
netsplain --client dual-stack-server.example.com --tcp --use_ipv6 true --verbose
```

### Secure Testing with TLS
```bash
# Server with TLS
netsplain --server --use_tls --tls_cert server.crt --tls_key server.key

# Client with TLS
netsplain --client secure-server.example.com --tcp --quic --use_tls
```

### QoS/DSCP Policy Validation
```bash
# Full QoS validation testing all major DSCP values
netsplain --client qos-server.example.com --qos --qos_mode full --export_results qos-compliance.json

# Test specific DSCP value (EF - Expedited Forwarding)
netsplain --client firewall.example.com --qos --qos_mode specific --qos_dscp 46 --verbose

# Default QoS sampling with regular traffic
netsplain --client router.example.com --qos --qos_mode default --tcp --udp
```

### Automated Testing
```bash
# JSON output for automation
netsplain --client test-server --tcp --udp --qos --qos_mode full --json --export_results "results-$(date +%Y%m%d-%H%M%S).json"
```
