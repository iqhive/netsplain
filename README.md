NetSplain

NetSplain is a command line network performance analyse / benchmarking tool.

It measures both TCP and UDP performance, and provides performance metrics such as;
- Minimum/Mean/Medium/Maximum single threaded TCP throughput (for small, medium and large transfers)
  - Including Time-to-first-byte and packet/frame delay metrics
- Minimum/Mean/Medium/Maximum multi-threaded TCP throughput (for small, medium and large transfers)
- Independant two-way MTU discovery
- Minimum/Mean/Medium/Maximum single threaded UDP throughput (for small, medium and large packet sizes)
  - Including two-way packet/frame loss, packet/frame delay and corruption statistics for each of these combinations

## Supported Features

- **TLS** encrypts TCP measurements when enabled.
- **IPv6** targets are supported alongside IPv4.
- **TCP Throughput Testing** (Status: complete)
  - Measures throughput for small (1KB), medium (64KB), and large (1MB) transfers
  - Supports single and multi-threaded (parallel) connections
  - Reports min/mean/median/max throughput
  - Reports time-to-first-byte and latency metrics
  - Configurable test duration and buffer size
- **UDP Throughput Testing** (Status: complete)
  - Measures throughput for small (128B), medium (512B), and large (1470B) packet sizes
  - Reports min/mean/median/max throughput
  - Reports packet/frame loss, delay, and corruption statistics
  - Configurable bandwidth and packet size
- **QUIC Protocol Tests** (Status: complete)
  - Measures throughput for small, medium, and large transfers
  - Reports latency and jitter metrics (min/mean/median/max)
  - Reports 95th and 99th percentile jitter statistics
  - Configurable test duration
- **MTU Discovery** (Status: complete)
  - Performs two-way MTU discovery using binary search
  - Reports discovered path MTU
- **Advanced Latency/Jitter Analysis** (Status: complete)
  - Collects detailed latency statistics
  - Calculates jitter (latency variation) metrics
  - Reports percentile values (95th, 99th) for critical analysis
- **Result Reporting** (Status: complete)
  - Human-readable CLI output
  - JSON output for automation or further processing
  - JSON file export with customizable filename
- **Server/Client Modes** (Status: complete)
  - Server listens for incoming test requests
  - Client initiates tests to a specified server
- **REST API** (Status: complete)
  - Start/stop server via API
  - Run TCP, UDP, MTU, or full test suites via HTTP endpoints
  - Retrieve results in JSON
- **Configuration** (Status: complete)
  - All options configurable via CLI flags or config file (`netsplain.json`)
  - Verbose mode for detailed logs
- **CI Build and Test Integration** (Status: complete)
  - Automated build pipeline for Linux, Windows, and macOS
  - Automated testing

## Roadmap Features

- Web UI Dashboard for real-time visualization and control (Status: planned)
- Automated scheduled testing and result storage (Status: planned)
- Additional result export formats (CSV, InfluxDB, Prometheus) (Status: planned)
- Custom test profiles (save/load configurations) (Status: planned)
- Distributed/clustered testing (mesh, multi-hop) (Status: planned)
- Authentication & access control for API (Status: planned)
