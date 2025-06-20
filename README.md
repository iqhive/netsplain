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

#### UDP Performance Testing (Status: complete)
- **Packet Sizes**: Small (128B), Medium (512B), Large (1470B) packets
- **Metrics**: Throughput, packet loss, corruption statistics, delay analysis
- **Rate Control**: Configurable target bandwidth and packet transmission rates
- **CLI Usage**: `--udp --udp_bandwidth 1000 --udp_packet 1470`

#### QUIC Protocol Testing (Status: complete)
- **Modern Protocol**: HTTP/3 underlying transport with TLS 1.3 encryption
- **Advanced Metrics**: Latency, jitter (min/mean/median/max), 95th/99th percentile statistics
- **Transfer Sizes**: Small, medium, and large data transfers
- **CLI Usage**: `--quic --duration 10`

#### MTU Discovery (Status: complete)
- **Algorithm**: Binary search for optimal Maximum Transmission Unit
- **Bidirectional**: Tests path MTU in both directions
- **Integration**: Works with all supported protocols
- **CLI Usage**: `--mtu_discovery`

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
netsplain --client 192.168.1.10 --tcp --udp --quic --mtu_discovery --parallel 4 --duration 30

# UDP performance test
netsplain --client 192.168.1.10 --udp --udp_bandwidth 1000 --udp_packet 1470 --duration 10

# QUIC with result export
netsplain --client example.com --quic --export_results results.json --json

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
- `--udp` - Run UDP tests (default: false)
- `--quic` - Run QUIC tests (default: false)
- `--mtu_discovery` - Run MTU discovery (default: false)
- `--parallel` - Parallel connections (default: 1)
- `--duration` - Test duration in seconds (default: 10)

#### Protocol-Specific Options
- `--tcp_buffer` - TCP buffer size in KB (default: 128)
- `--udp_packet` - UDP packet size in bytes (default: 1470)
- `--udp_bandwidth` - UDP target bandwidth in Mbps (default: 1000)

#### Security Options
- `--use_tls` - Enable TLS encryption (default: false)
- `--tls_cert` - Path to TLS certificate file
- `--tls_key` - Path to TLS private key file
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

### Planned Enhancements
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

# Comprehensive test suite
netsplain --client localhost --tcp --udp --quic --mtu_discovery --export_results results.json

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
netsplain --client production-server.example.com --tcp --udp --parallel 4 --duration 30 --export_results baseline.json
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

### Automated Testing
```bash
# JSON output for automation
netsplain --client test-server --tcp --udp --json --export_results "results-$(date +%Y%m%d-%H%M%S).json"
```
