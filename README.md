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
- **TCP Throughput Testing**
  - Measures throughput for small (1KB), medium (64KB), and large (1MB) transfers
  - Supports single and multi-threaded (parallel) connections
  - Reports min/mean/median/max throughput
  - Reports time-to-first-byte and latency metrics
  - Configurable test duration and buffer size
- **UDP Throughput Testing**
  - Measures throughput for small (128B), medium (512B), and large (1470B) packet sizes
  - Reports min/mean/median/max throughput
  - Reports packet/frame loss, delay, and corruption statistics
  - Configurable bandwidth and packet size
- **MTU Discovery**
  - Performs two-way MTU discovery using binary search
  - Reports discovered path MTU
- **Result Reporting**
  - Human-readable CLI output
  - JSON output for automation or further processing
- **Server/Client Modes**
  - Server listens for incoming test requests
  - Client initiates tests to a specified server
- **REST API**
  - Start/stop server via API
  - Run TCP, UDP, MTU, or full test suites via HTTP endpoints
  - Retrieve results in JSON
- **Configuration**
  - All options configurable via CLI flags or config file (`netsplain.json`)
  - Verbose mode for detailed logs

## Roadmap Features

- Web UI Dashboard for real-time visualization and control
- Automated scheduled testing and result storage
- Result export/import (CSV, InfluxDB, Prometheus, etc.)
- Advanced latency/jitter analysis (percentiles, histograms)
- Custom test profiles (save/load configurations)
- Distributed/clustered testing (mesh, multi-hop)
- Authentication & access control for API
- CI/CD integration plugins/scripts
