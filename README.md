# NetSplain

<p align="center">
  <img src="docs/hero.svg" width="836" alt="Animated NetSplain terminal: hexadecimal wordmark, illustrative TCP throughput convergence, UDP loss split into missing, reordered and corrupted packets, a build command, and the IQ Hive logo.">
</p>

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A link can pass every speed test and still break the traffic that matters: a firewall that drops TCP Fast Open SYN data, a router that re-marks DSCP, a middlebox that clamps the MSS, a queue that bloats under load. NetSplain is a command-line network testing tool, inspired by iperf, built to find those problems. It measures throughput, latency, jitter and loss over TCP, UDP, QUIC and multipath QUIC in both directions, and then works out what on the path is misbehaving, where, and how often.

It runs as a server on one end and a client on the other (both NetSplain), with a REST API, scheduled testing and an interactive terminal UI for when you are not at the command line.

## What NetSplain does

### Throughput, both ways

- **TCP, UDP and QUIC tests** in small, medium and large transfer sizes, with parallel streams (`--parallel`). TCP also runs over TLS (`--use-tls`), and as dedicated TCP Fast Open and TLS Fast Open tests.
- **Both directions by default.** Each test measures the upload, then reverses on the same connection to measure the download, so asymmetric links and one-way policers show up. `--one-way` measures the upload only.
- **UDP loss split three ways**: datagrams that never arrived, arrived out of order, or arrived with a corrupted payload, plus RFC 3550 jitter.
- **Multipath QUIC** (`--mp-quic`): one connection over several local addresses, with a per-path breakdown of rates and of declared versus real loss.
- **Congestion control reporting**: each leg names its sender's congestion control algorithm, read from the socket where the OS allows it.
- **Kernel TCP statistics** per stream (TCP_INFO on Linux and FreeBSD, SIO_TCP_INFO on Windows, TCP_CONNECTION_INFO on macOS): RTT, congestion window and retransmissions, plus timeouts on Linux and Windows.
- **Auto or timed runs**: auto mode stops a TCP test once throughput converges; timed mode runs for the full `--duration`.

### Path diagnostics

- **TCP Fast Open diagnostics**: every TCP and TLS test dials with TFO, reports per stream whether the SYN data was used, flags connections that stall after the handshake, and investigates where on the path TFO breaks and how often.
- **Investigations** that send their own probes when a detector fires, or always with `--investigate`: the TFO path, an MSS clamp hop walk, and a map of what the path does to all 64 DSCP values.
- **MTU discovery** with Don't-Fragment probes.
- **Bufferbloat**: latency and loss at idle and under load, upload and download, with suitability verdicts for audio, video calls, gaming, web browsing and 4K streaming.
- **QoS/DSCP validation**: whether DSCP markings arrive as sent or are re-marked.
- **DNS and HTTP tests**: query and request latency, serial and in parallel.
- **Impairment injection** (`--impair`): add loss, delay, jitter and reordering to the UDP upload, with no OS tooling.

### Capture and analysis

- **Automatic packet capture**: each run writes a headers-only rotating capture, keeps the segments around detected problems, and warns when the capture itself may be limiting throughput.
- **PCAP analysis** after every run, and offline with `--analyze-pcap`: TCP loss and recovery, handshake options and MSS, ECN and DSCP marking, and UDP datagrams that never arrived. With both ends' captures it shows what changed between them, from MSS clamping to NAT.
- **Kernel metrics** on Linux with `--use-bpf`: RTT, retransmissions, queueing delay and dropped packets with the reason, as this host's kernel saw them. `--use-xdp` adds a count at XDP. See [Kernel metrics](#kernel-metrics-ebpf).

### Running it

- **REST API** with API keys, admin keys, rate limiting and an audit log, covering every test and the server itself.
- **Scheduled testing**: TCP and UDP jobs on an interval, with results kept in a CSV trend store and exposed as Prometheus metrics.
- **Anomaly alerts**: each scheduled job learns its normal range and POSTs a webhook when a run falls outside it.
- **Interactive terminal UI** (`--cli-ui`) and an enhanced display (`--enhanced-display`) with per-stream and per-interval detail.
- **JSON output and export** (`--json`, `--export-results`), and a `netsplain.json` configuration file.
- **IPv4 and IPv6**: both address families are tested when the server has both.

### Platforms

| | Linux | macOS | Windows | FreeBSD |
|---|---|---|---|---|
| Throughput tests (TCP, UDP, QUIC) | yes | yes | yes | yes |
| MP-QUIC over several local addresses | yes | yes | one address | several IPv6, one IPv4 |
| TCP Fast Open client | yes | no | no | no |
| Per-stream kernel TCP statistics | TCP_INFO | TCP_CONNECTION_INFO | SIO_TCP_INFO | TCP_INFO, no byte counts |
| Congestion control | per socket | host default | inferred | per socket |
| Live packet capture | libpcap (root or CAP_NET_RAW) | libpcap (root or /dev/bpf access) | [Npcap](https://npcap.com) | no |
| Offline PCAP analysis | yes | yes | yes | yes |
| Kernel metrics (`--use-bpf`, `--use-xdp`) | eBPF (root or capabilities) | no | no | no |
| Tested in CI | yes | yes | yes; Npcap-dependent tests skip | no |

[FEATURES.md](FEATURES.md) holds every feature's status, design and developer notes, and the roadmap.

## Installation

### Binary packaging

No binary releases have been published. Packaging configuration is provided for future releases; build from source below.

### Build from source
```bash
git clone https://github.com/iqhive/netsplain.git
cd netsplain
go mod download
go build -o netsplain ./cmd/netsplain
```

## Quick start

Start a server on one host. It listens for TCP on 5201, TLS on 5202 (with a self-signed certificate), UDP on 5201 and QUIC on 5202:

```bash
netsplain --server
```

From another host, run the default test set (MTU discovery, QoS, DNS, TCP Fast Open, TLS Fast Open, UDP, QUIC, HTTP and bufferbloat), or pick tests:

```bash
netsplain --client 192.168.1.10
netsplain --client 192.168.1.10 --tcp --udp --quic --duration 20
netsplain --client 192.168.1.10 --tcp --parallel 8 --duration 60 --export-results results.json
```

Each address of the server (IPv4 and IPv6) is tested in turn. Results print as one table per test, with an Up column (client to server) and a Down column (server to client) for each size.

### TCP Fast Open readiness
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

A third gives both builds, so a result can be matched to the versions that produced it. The JSON summary carries the same as `netsplain_version` and `server_versions` (by address):

```
NetSplain: client dev; server dev (linux)
NetSplain: client dev; server unknown (older netsplain server)
```

## Command line reference

### Server mode
```bash
# Basic server: TCP on 5201 and TLS on 5202 (self-signed certificate), both with TCP Fast Open
netsplain --server

# Server with custom ports and your own certificate; --use-tls makes the TLS listener required
netsplain --server --server-address 0.0.0.0 --tcp-port 5201 --udp-port 5201 --tls-port 5202 --quic-port 5202 --use-tls --tls-cert cert.pem --tls-key key.pem

# Server without the TLS listener
netsplain --server --tls-listener=false

# Server with API enabled
netsplain --server --api-address 0.0.0.0:5200 --api-key your-secret-key --verbose

# Server that also accepts MP-QUIC tests on UDP 5203
netsplain --server --mp-quic
```

### Client mode
```bash
# Basic TCP test
netsplain --client 192.168.1.10:5201

# Most tests at once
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

# QUIC plus MP-QUIC over two local addresses (one path each); the server runs with --mp-quic
netsplain --client 192.168.1.10 --quic --mp-quic --mp-quic-local-addrs 192.168.1.20,10.0.0.20
```

### Options

#### Network
- `--server` - Run in server mode (default: false)
- `--server-address` - Server bind address (default: "0.0.0.0")
- `--client` - Client mode server target (format: host:port or host). An explicit port overrides the default TCP and UDP ports (5201); `--tcp-port`/`--udp-port` set to non-default values take precedence.
- `--tcp-port` - TCP port (default: 5201)
- `--tls-port` - TLS-over-TCP port (default: 5202)
- `--udp-port` - UDP port (default: 5201)  
- `--quic-port` - QUIC port (default: 5202); the server firewall must allow this port over UDP.
- `--mp-quic-port` - MP-QUIC port (default: 5203, UDP); used only with `--mp-quic`. It must differ from `--quic-port` and `--udp-port`.
- `--use-ipv6` - Enable IPv6 testing (default: true)

#### Tests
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
- `--one-way` - Measure the upload only; by default each TCP, UDP and QUIC test also measures the download on the same connection (default: false). See [Bidirectional throughput](#bidirectional-throughput).
- `--dns`, `--http` - Run the DNS and HTTP tests (default: false; both are in the default set). See [DNS and HTTP tests](#dns-and-http-tests).

- `--udp` - Run UDP tests (default: false)
  CLI and interactive runs first require a reply to a small UDP probe. If the server's UDP measurement port does not respond after three attempts, the UDP throughput group is skipped for that address instead of sending traffic for every test size. Other tests continue.
- `--quic` - Run QUIC tests (default: false)
- `--mp-quic` - Enable MP-QUIC (default: false). It is an enable flag, not a test selector: the client adds the MP-QUIC test to whatever else runs (with no other test flag, to the default set), and the server opens its MP-QUIC listener. See [MP-QUIC](#mp-quic-multipath-quic).
- `--mtu-discovery` - Run MTU discovery (default: false). Probes are sent with Don't-Fragment set (Linux, macOS, FreeBSD, Windows); on other platforms discovery reports an error rather than a fabricated MTU. macOS and FreeBSD send no UDP datagram larger than `net.inet.udp.maxdgram` (9216 bytes by default), so discovery stops there (9244 over IPv4) and warns that the path MTU is at least that; raise the sysctl to measure jumbo paths beyond it. On Windows, Go's clock advances in timer ticks (0.5-15.6 ms), so latency, jitter and time-to-first-byte below a tick read as 0 or one tick.
- `--mtu-hint` - MTU hint for testing in bytes (0 = auto-detect from TCP MSS, default: 0)
- `--qos` - Run QoS/DSCP validation tests (default: false)
- `--parallel` - Parallel connections (default: 1)
- `--duration` - Test duration in seconds (default: 10)

#### Protocol settings
- `--tcp-buffer` - TCP socket buffer size in KB (default: 0 = kernel autotuning). A fixed size disables autotuning and caps each stream at roughly size/RTT, so only set it to reproduce a specific buffer configuration.
- `--udp-packet` - UDP packet size in bytes for the large UDP test (default: 1400, range 16-65507); the small/medium sizes use `--small-payload-size`/`--medium-payload-size` or their built-in defaults.
- `--udp-bandwidth` - UDP target bandwidth in Mbps (default: 1000)

#### MP-QUIC
Used only with `--mp-quic`; all of them work in `netsplain.json` under the same names.
- `--mp-quic-port` - Server and client UDP port for MP-QUIC (default: 5203)
- `--mp-quic-local-addrs` - Client: comma-separated local source addresses, one path each, primary first (default: empty, meaning one path from the routing table's source). Only addresses of the server address's family are used.
- `--mp-quic-scheduler` - `round-robin` (default), `min-rtt` or `low-latency`
- `--mp-quic-max-paths` - Paths per connection, 1-16 (default: 4), counting the handshake's path. Each end advertises it as its IETF Multipath QUIC path limit (`initial_max_path_id` = paths - 1), so on the server it caps the paths one client connection may open.

#### QoS/DSCP
- `--qos-mode` - QoS test mode: `disabled`, `default` (the 21 standard per-hop behaviour values), `specific` (only `--qos-dscp`) or `full` (with bursts, the same values as `default`) (default: `default`)
- `--qos-all-dscp` - Send all 64 DSCP values instead of the 21 standard ones (default: false)
- `--qos-dscp` - Specific DSCP value to test (0-63, default: 0)
- `--num-dscp-packets` - Number of DSCP bursts (each burst contains eight DSCP packets) (default: 8)
- `--qos-bandwidth` - QoS test bandwidth in Mbps (default: 100)

#### TLS and security
- `--use-tls` - Client: run the TCP test over TLS (to `--tls-port`), with TCP Fast Open like the plain TCP test. Server: make the TLS listener required, so the server refuses to start when it cannot open it (default: false)
- `--tls-listener` - Server: also listen for TLS-over-TCP tests on `--tls-port`, with TCP Fast Open and a self-signed in-memory certificate unless `--tls-cert`/`--tls-key` are given (default: true). If the port or certificate fails, the server warns and keeps serving TCP/UDP/QUIC, unless `--use-tls` is set
- `--tls-cert` - Path to TLS certificate file
- `--tls-key` - Path to TLS private key file
- `--tls-verify-cert` - Verify TLS certificates (default: false)
- `--tls-session-resume` - Enable TLS session resumption for Fast Open (default: true)

#### Bufferbloat
- `--bb-duration` - Test duration in seconds (default: 10)
- `--bb-probe-hz` - Latency probe rate in Hz (default: 5)
- `--bb-proto-test` - Protocol of the latency probes: `tcp`, `udp` or `quic` (default: `tcp`)
- `--bb-proto-load` - Protocol of the load: `tcp`, `udp` or `quic` (default: `tcp`)
- `--bb-bandwidth` - UDP load bandwidth in Mbps (default: 100)
- `--bb-packet` - UDP load packet size in bytes (default: 1200)
- `--bb-uplink`, `--bb-downlink` - Run the uplink and downlink load phases (default: both; the downlink phase needs TCP load)

#### DNS and HTTP
- `--dns-server-ip`, `--dns-server-port` - DNS server to query (default: 8.8.8.8, 53)
- `--dns-record-name`, `--dns-record-type` - What to query (default: `www.google.com`, `A`; also AAAA, CNAME, MX, TXT, NS)
- `--dns-queries`, `--dns-serial`, `--dns-parallel` - Total queries, how many go one at a time first, then how many at once (default: 10, 1, 5)
- `--http-url`, `--http-method` - Request to time (default: `https://www.google.com`, `GET`)
- `--http-payload`, `--http-payload-file` - Request body
- `--http-queries`, `--http-serial`, `--http-parallel` - As for DNS (default: 10, 1, 5)

#### Impairment
- `--impair` - Emulate a bad link on the UDP upload: `loss=0.5%,delay=50ms,jitter=10ms,reorder=0.1%`, any subset. See [Impairment injection](#impairment-injection).

#### Packet capture and analysis
- `--pcap-auto` - Capture every run automatically, headers only, into a rotating ring (default: true)
- `--pcap` - Capture into one file instead
- `--pcap-dir`, `--pcap-segment-mb`, `--pcap-ring-mb`, `--pcap-pinned-mb`, `--pcap-rotate-seconds` - The ring's location and sizes
- `--pcap-filter` - Your own BPF filter (default: built from the tests' ports)
- `--pcap-full-packets` - Capture whole packets rather than headers (default: false)
- `--pcap-analyze` - Analyse the run's own capture after each address (default: true)
- `--analyze-pcap`, `--analyze-pcap-peer`, `--analyze-pcap-from`, `--analyze-pcap-to`, `--analyze-pcap-local` - Analyse existing captures. See [Packet capture](#packet-capture) and [PCAP analysis](#pcap-analysis).
- `--use-bpf` - Linux: also collect kernel metrics of the tests' flows with eBPF (default: false). See [Kernel metrics](#kernel-metrics-ebpf).
- `--use-xdp` - Linux: `--use-bpf`, plus a count of the server's packets at XDP (default: false). It can lower the download rate. See [Kernel metrics](#kernel-metrics-ebpf).

#### Scheduling and alerts (server API)
- `--store` - CSV file for scheduled test results; enables `/api/schedule/*`
- `--anomaly-alert` - POST a webhook when a scheduled run deviates from its job's baseline (default: false)
- `--alert-webhook` - Default webhook URL
- `--anomaly-threshold` - Standard deviations that count as anomalous (default: 3.0)

#### Display
- `--cli-ui` - Interactive terminal UI
- `--enhanced-display` - Every collected metric: per-stream TCP statistics, retransmissions, interval data, timing
- `--monitoring-interval` - Seconds between live progress updates (default: 1)

#### Output
- `--version` - Print the version, commit, build date, Go version and platform, and exit
- `--json` - Output results in JSON format (default: false)
- `--export-results` - Export results to JSON file
- `--verbose` - Enable verbose logging (default: false)
- `--log-level`, `--log-format` - `debug`, `info`, `warn` or `error`; `console` or `json`

#### API
- `--api-address` - API server bind address (default: "0.0.0.0:5200")
- `--api-key` - API key; the API only listens when one is set
- `--api-admin-key` - Admin key for `/api/admin/*` (key management and the audit log)
- `--api-rate-limit` - Requests per minute per client (default: 100)
- `--api-audit-log` - Audit log file

## Configuration file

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
  "mp-quic": false,
  "mp-quic-port": 5203,
  "mp-quic-local-addrs": "",
  "mp-quic-scheduler": "round-robin",
  "mp-quic-max-paths": 4,
  "api-address": "0.0.0.0:5200",
  "api-key": "",
  "json": false,
  "verbose": false
}
```

The keys are the flag names. The file is optional and read from the working directory; command-line flags override it. `{"mp-quic": true}` alone enables MP-QUIC on a server or client.

## Bidirectional throughput

Every TCP (plain and TLS), TCP Fast Open, TLS Fast Open, UDP and QUIC test runs its upload, then the server becomes the sender on the same connection for an independently timed download. The client never opens a listener, so the NAT and firewall state the upload created carries the download, and a run takes about twice `--duration`. Each leg is measured by its receiver, and nothing combines the two into one figure: the tables show `Up` and `Down` columns, and the JSON nests the download as `download` inside each result. `--one-way` (API `one_way`) selects upload only.

A server accepts 128 downloads at once and 32 from one source address, the TCP load of a bufferbloat downlink included, so `--parallel` above 32 from one host gets `download refused by server (busy)`.

## Bufferbloat

`--bufferbloat` measures latency at idle, then again while a load fills the link, uplink and downlink in turn. The load is TCP by default: it starts with four connections and adds one a second until throughput levels off (within 10% for three seconds) or reaches 32. `--bb-proto-load` and `--bb-proto-test` switch the load and the latency probes to UDP or QUIC. The results give baseline and loaded latency and jitter, loss in each phase, throughput in each direction, the bufferbloat figure (the worse direction's added latency) and verdicts for audio, video calls, gaming, web browsing and 4K streaming. Probes that time out count as samples of at least 2 seconds, and the test waits for the queue to drain between phases.

## QoS and DSCP

`--qos` sends bursts of UDP datagrams marked with DSCP values, and the server reports the values it received, so you can see which markings survive the path and which are re-marked or cleared. `--qos-mode default` (the default) sends the 21 standard per-hop behaviour values, `specific` only `--qos-dscp`, and `--qos-all-dscp` all 64. The `dscp-map` investigation (`--investigate`) maps all 64 values in one go.

A value this host could not mark its packets with is reported as `not marked`, because what arrives then says nothing about the path. That is the normal result on a Windows client: Windows accepts the DSCP a program asks for and leaves the packets as they are. Run the test from Linux, macOS or FreeBSD, or have a Windows QoS policy mark netsplain's traffic and test that one value with `--qos-mode specific`.

## DNS and HTTP tests

`--dns` times queries to `--dns-server-ip` for `--dns-record-name`, first `--dns-serial` one at a time, then `--dns-parallel` at once, and reports latency and failures. `--http` does the same for HTTP or HTTPS requests to `--http-url`, with the method and body you give. Neither needs a NetSplain server: they test the resolver and web server you point them at.

## Impairment injection

`--impair loss=1%,delay=30ms,jitter=5ms,reorder=0.1%` makes the client's UDP upload behave like a bad link (any subset of the four terms), with no `tc`/netem and no special privileges, on every platform. Delay and jitter go up to 10 seconds each. Loss drops datagrams after counting them as sent, delay and jitter go through one ordered queue (so a fixed delay reorders nothing), and reordering holds a share of datagrams back behind later ones. Only the UDP upload is impaired: the download, TCP and QUIC are not.

## Scheduled testing, trends and alerts

A server started with `--store results.csv` and an API key runs TCP and UDP tests on a schedule and keeps every result:

```bash
netsplain --server --api-key your-secret-key --store results.csv --anomaly-alert --alert-webhook https://hooks.example.com/netsplain

curl -X POST http://localhost:5200/api/schedule/create -H "X-API-Key: your-secret-key" -H "Content-Type: application/json" \
  -d '{"test_type": "tcp", "server_addr": "203.0.113.10", "server_tcp_port": 5201, "interval_seconds": 300, "duration": 10}'
```

- Each run, successful or not, is appended to the CSV file. `GET /api/schedule/results?id=...` returns a job's history, and `GET /api/schedule/metrics` exposes the latest result of every job in Prometheus text format, for scraping.
- Jobs are saved beside the store (`results.csv.jobs.json`) and resume under the same IDs when the server restarts.
- With `--anomaly-alert`, each run is compared with its job's own history (the mean and standard deviation of throughput, loss, jitter and latency over past successful runs). A run more than `--anomaly-threshold` standard deviations out (default 3) POSTs the findings to the job's webhook, or to `--alert-webhook`. A job needs a few runs of history before it can alert.
- `GET /api/schedule/list` shows each job's run count, last result and last anomaly; `POST /api/schedule/delete` stops it.

## Interactive UI and enhanced display

`--cli-ui` opens a terminal UI: pick tests and settings, run them against a server directly or through a remote NetSplain API, and watch per-leg progress and results. Remote mode asks for the API endpoint, the API key and the server to test, named as the API host reaches it. `--enhanced-display` prints everything the tests collected, including per-stream TCP statistics and the TCP Fast Open stream table, retransmissions, per-interval throughput and connection timing. On a terminal, progress is one live line per test.

## REST API

A server started with `--api-key` also serves a REST API on `--api-address` (default `0.0.0.0:5200`), and exits with an error when it cannot listen there. Every request needs the key in `X-API-Key`; `--api-admin-key` adds key management (`/api/admin/keys`, `generate`, `revoke`) and the audit log (`/api/admin/audit`). Requests are rate-limited per client (`--api-rate-limit`), and `--api-audit-log` records every authenticated request with a key fingerprint, never the key itself.

- Tests: `/api/test/tcp`, `tcp_fastopen`, `tls_fastopen`, `udp`, `quic`, `mp_quic`, `mtu`, `mss_clamp`, `qos`, `dns`, `http`, `bufferbloat`, and `/api/test/full` for a whole run. One test runs at a time; a second gets HTTP 409.
- Server: `/api/server/start`, `/api/server/stop`, `/api/health` (the only route without a key), `/api/version` (the build, as `--version` gives it).
- Investigations: `/api/investigate`.
- Scheduling: `/api/schedule/create`, `list`, `delete`, `results`, `metrics`.
- Configuration: `/api/config/get`, `/api/config/set`.

The API accepts both `snake_case` and `dashed-case` JSON keys. Some examples:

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
  -d '{"server_addr": "localhost", "server_udp_port": 5201, "mode": "specific", "dscp": 46, "duration": 10, "bandwidth": 100}'

# Start a server with the MP-QUIC listener (port 0 binds an ephemeral port, like the other ports)
curl -X POST http://localhost:5200/api/server/start \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"address": "0.0.0.0", "tcp_port": 5201, "udp_port": 5201, "quic_port": 5202, "mp_quic": {"port": 5203, "scheduler": "round-robin", "max_paths": 4}}'

# Run the MP-QUIC test via API (400 for options this host cannot use, e.g. two IPv4 addresses on FreeBSD)
curl -X POST http://localhost:5200/api/test/mp_quic \
  -H "X-API-Key: test-key-123" \
  -H "Content-Type: application/json" \
  -d '{"server_addr": "192.168.1.10", "server_mp_quic_port": 5203, "local_addrs": ["192.168.1.20", "10.0.0.20"], "scheduler": "round-robin", "duration": 10}'
```

## TCP Fast Open diagnostics and investigations

TCP Fast Open (TFO) lets a client put its first request in the SYN. It is not TLS-only: NetSplain's plain TCP test and its TLS TCP test both dial with TFO by default (the JSON request, or the TLS ClientHello, rides in the SYN), next to the dedicated `--tcp-fastopen`/`--tls-fastopen` tests. That makes every TCP run a TFO measurement too, which matters because middleboxes that mishandle TFO break real traffic in ways ordinary tests never see.

**Per-stream status.** Each TCP/TLS result carries the kernel's view of every stream (`tcp_streams[]` in the JSON: `syn_data`, `fast_open_client_fail`, `ready_ms`, `early_response`, the client's TCP_INFO at the end of the upload and, from a server that reports socket diagnostics, the server's view of the same connection: its TCP_INFO, its TFO verdict and its host counters). On Windows the kernel view comes from `SIO_TCP_INFO` (no elevation needed): RTT, cwnd, windows, bytes sent/received/retransmitted and Windows' own retransmit and timeout episode counts. Windows does not report the TFO outcome, so `syn_data` is absent there (`no_syn_data` marks it). macOS (`TCP_CONNECTION_INFO`) and FreeBSD (its own `TCP_INFO`) report RTT, cwnd, windows and retransmissions, but no timeout counts (`no_rto_counts`). The retransmission total is estimated from bytes on macOS and is a lower bound on FreeBSD with segmentation offload on. FreeBSD also has no byte counts (`no_byte_counts`) and no TFO outcome, so the retransmitted share is unknown and a FreeBSD stream is never flagged as stalled. The tables gain a `Fast Open` row only when a stream tried TFO:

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

Congestion control only governs the sender, so each throughput leg reports the algorithm of its own sender: the **Up** column is the client's socket, the **Down** column the server's. The TCP, TCP Fast Open, TLS Fast Open, QUIC and MP-QUIC tables gain a `Congestion Control` row, and the bufferbloat table a `Load Congestion Control` row (TCP/TLS or QUIC load only):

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
| `library` | Fixed by the QUIC library at a reviewed version | QUIC (quic-go: NewReno), MP-QUIC (mp-quic-go v0.3.1: NewReno, one uncoupled controller per path) |
| `unknown` | Nothing to go on; `detail` says why | other platforms, older servers |

- **QUIC** libraries do not expose their controller. NetSplain reads the linked quic-go or mp-quic-go version from the binary's build info and looks it up in a reviewed table (the reviewed quic-go versions hard-code NewReno). A version outside the table is reported as `inferred`.
- **Older servers** send no congestion control. TCP and TLS downloads then read `unknown (old server)`, a QUIC download `newreno? (server)` (inferred), even when the server runs bbr.
- **Bufferbloat**: a UDP load has no congestion control (NetSplain paces it) and reports none.
- The per-address line before the TCP tests gives both hosts' configuration (see [TCP Fast Open readiness](#tcp-fast-open-readiness)); a server's probe reply carries it as `server-info.congestion`.

JSON (`--json`, `--export-results`, the API): `congestion_control` on each leg (the top-level result is the upload, `download` the download), the raw per-stream names in `tcp_streams[].congestion_control` and `tcp_streams[].server.congestion_control`, and `bb_congestion_uplink` / `bb_congestion_downlink` on a bufferbloat result:

```json
"congestion_control": {"algorithm": "cubic", "side": "client", "source": "socket"},
"download": {
  "congestion_control": {"side": "server", "source": "unknown", "detail": "older server"}
}
```

Limitations: macOS and Windows have no per-socket query, so their values are host defaults or inferences (an L4S/Prague or LEDBAT connection on macOS, or a Datacenter/DCTCP template on Windows, is not visible). Linux defaults are per network namespace, which is why the socket read is what each leg reports. QUIC values come from the library version, not a runtime query; there is no cwnd or state reporting (packet tracing adds measurement overhead). Trend CSV stores (`--store`) record the algorithm of each leg's sender (`cc_up`, `cc_down`); the supported 26-column base schema is expanded atomically on its first append. Readers limited to that base width skip wider rows.

## MP-QUIC (multipath QUIC)

`--mp-quic` adds a multipath QUIC throughput test. One QUIC connection sends over several paths at once, one per local address given with `--mp-quic-local-addrs`, and the result shows how the traffic was split.

- **Implementation**: [mp-quic-go](https://github.com/qoke/mp-quic-go) at `v0.3.1`, which speaks IETF Multipath QUIC ([draft-ietf-quic-multipath-21](https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-21)). The test protocol on top is NetSplain's own, so **both ends must run NetSplain**. It runs on its own UDP port (`--mp-quic-port`, default **5203/udp**) with ALPN `netsplain-mpquic-v1`; the standard QUIC test (quic-go, port 5202) is untouched.
- **Source and licence**: The pinned multipath module is a fork of quic-go. Its code carries the MIT licence. The fork has separate terms for its logo and brand assets. [Source at the pinned revision](https://github.com/qoke/mp-quic-go/tree/084c13ea3834fbe58cedb63db9208951d714f839) · [Licence](https://github.com/qoke/mp-quic-go/blob/084c13ea3834fbe58cedb63db9208951d714f839/LICENSE)
- **Protocol compatibility**: both endpoints negotiate ALPN `netsplain-mpquic-v1`; unsupported protocols fail the TLS handshake. The standard QUIC measurement framing uses protocol identifier 1. These identifiers select wire formats and do not refer to NetSplain releases.
- **Enable it** with `--mp-quic` on both ends, or `"mp-quic": true` in `netsplain.json`. On the server the listener is best effort: if the port is taken it warns and TCP, UDP and QUIC still run, and it is advertised in the probe reply (`mp_quic_port`, capability `mp-quic`) only while it runs. On the client the test is added to whatever else runs; it runs the Large size, upload then download unless `--one-way`.
- **Paths**: the client opens one path per `--mp-quic-local-addrs` address of the server address's family, primary first. With one address (or none) the test runs single-path and says so. Up to `--mp-quic-max-paths` paths (default 4). An address that is not one of the host's (a typo, an interface that is down) is left out with a note, `path 192.0.2.55 skipped: not usable on this host (bind: cannot assign requested address)`, and the test runs on the others; if none is usable it fails naming them. A path whose address cannot send once connected (no route from that source) is abandoned and the test runs on the others, with a note such as `path 10.0.0.20 failed: cannot reach the server from it (sendmsg: network is unreachable)`.
- **Schedulers**: `round-robin` alternates eligible paths; `min-rtt` favors lower round-trip times; `low-latency` selects the eligible path with the smallest smoothed RTT. None estimates path capacity.

```bash
# Server (both ends must be NetSplain with MP-QUIC)
netsplain --server --mp-quic

# Client: QUIC and MP-QUIC over two interfaces
netsplain --client 192.168.1.10 --quic --mp-quic --mp-quic-local-addrs 192.168.1.20,10.0.0.20
```

The results show an `MP-QUIC TEST RESULTS` table (the QUIC rows, `Congestion Control` and `Paths`, the paths that carried traffic out of those opened) and an `MP-QUIC PATHS` table with one row per path and leg:

```
│ Leg         │  Path │                    Local → Remote │   Mbps │  Share │  Pkts Sent │  Pkts Recv │  Declared Lost │  Real Lost │  SRTT (ms) │
│ Large Up    │     0 │ 127.0.0.1:40000 → 127.0.0.1:5203  │    8.0 │  50.0% │       1000 │       1000 │              3 │          0 │       20.0 │
│ Large Up    │     1 │ 127.0.0.2:40000 → 127.0.0.1:5203  │    8.0 │  50.0% │       1000 │        999 │              0 │          1 │       40.0 │
MP-QUIC: round-robin scheduler, multipath negotiated, max 4 paths; local addresses 127.0.0.1, 127.0.0.2
```

`Pkts Sent` and `Pkts Recv` are the leg's sender and receiver socket counters for the path's address tuple, so `Real Lost` is what actually went missing; `Declared Lost` is what the sender's QUIC stack declared lost. Both ends' counts are cut where the server ends each leg (the client's own cut is bracketed between finishing its side of the leg and reading the server's result), so the packets that cross the result frame are not reported as loss; in a bidirectional run `Real Lost` covers the whole connection in the leg's direction. When the leg's sender reports its per-path congestion window, two more columns follow: `Cwnd End/Peak` and `In Flight End/Peak`, the sender's congestion window and unacknowledged bytes on the path at the leg's end and the highest value during the leg (the client's on Up, the server's on Down; `-` for a path with no figures). `--enhanced-display` adds each path's bring-up time and RTT variance and the server's raw per-tuple counters (with its window on Down, where it is the sender). In the JSON, each leg carries `mp_quic` with `negotiated`, `scheduler`, `paths[]` (with `cwnd_bytes`, `bytes_in_flight`, `peak_cwnd_bytes` and `peak_bytes_in_flight` when reported) and `server_flows[]`, and the summary `server_mp_quic_port`. The API offers `POST /api/test/mp_quic` and an `mp_quic` object on `POST /api/server/start` (see [REST API](#rest-api)).

Errors identify missing listeners, protocol mismatches, unreachable UDP endpoints and local send failures. When a probe advertises a different listener port, the diagnostic includes that port.

Caveats:
- **CPU limits**: GSO is used only while one path can send. Multiple active paths require more per-packet work and can become CPU-bound.
- **RTT skew**: every path has its own packet-number space, loss recovery and uncoupled congestion window. Compare declared and observed loss when diagnosing paths with different RTTs.
- **Platforms**: Windows sends from one local address only; FreeBSD from one IPv4 address (several IPv6 addresses work). Several addresses on those are a configuration error. The test suite runs on Linux, macOS and Windows in CI; FreeBSD support is limited to the socket capabilities described above.
- **NAT**: path tags connect client source addresses to server-observed tuples. Shared path IDs provide a fallback when tags are unavailable. A flow that cannot be matched has unknown remote counters (`peer_matched: false`); its remote figures and real loss display as `-`.
- **Statistics**: per-path rates count UDP payload bytes, QUIC headers, retransmissions and ACKs included, so they add up to slightly more than the goodput. Per-path RTT mixes in the return path. The second path starts carrying traffic 2-3 RTTs after the handshake.
- **Interactive UI** (`--cli-ui`): `MP-QUIC Test` is a row of the test selection (ticked from the start with `--mp-quic`); a hint under the list names the settings it will use. Locally it runs the Large size with the `--mp-quic-*` settings and live progress per leg; the results show the throughput table followed by one line per leg and path (rate, share, declared and real loss, SRTT, window) and the notes. In remote API mode it calls `POST /api/test/mp_quic` with the port, scheduler and path limit, but not `--mp-quic-local-addrs`, which names this machine's addresses: the API host runs one path from its own source address.
- Not covered: trend CSV stores (scheduled jobs are TCP or UDP only) and sizes other than Large. The automatic PCAP filter includes `--mp-quic-port` on both ends. Both QUIC libraries honour the `QUIC_GO_*` environment variables and may each print a UDP buffer warning; the binary grows by about 1.4 MB.

## Packet capture

Unless `--pcap-auto=false`, each client run and each server captures the test traffic into a rotating ring of pcap segments with a JSON index, in the temp directory or `--pcap-dir`. The filter is built from the tests' ports, so nothing else is captured.

- **Headers only** (128 bytes per packet) unless `--pcap-full-packets`. Every record keeps the packet's original length, so the analysis loses nothing; whole packets are for reading payloads, and cost CPU and disk on fast links.
- **Rotation and pins**: the ring keeps `--pcap-ring-mb` per kind (256 MB on a server, 128 MB on a client) and at most 4,096 segments, deleting the oldest unpinned segment first. On a volume with less room it makes do with what there is. On a network drive each write waits for the server, so a slow one can cost packets. Segments around something worth keeping are pinned: on the server, investigation trials and connections whose own counters show loss or a stall; on the client, a pass whose problem detector fired or that ran an investigation.
- **Capture pressure**: each capturing end watches its own CPU and the kernel's dropped-packet counter during every test, and says so under the results when the capture may have limited throughput.
- **Where it works**: Linux and macOS through libpcap, Windows through Npcap (WinPcap is not supported). Capture needs root or CAP_NET_RAW on Linux, root or read access to `/dev/bpf*` on macOS, and Npcap on Windows; without them the run says what is missing and carries on without a capture.
- **Which interface**: a client captures where its traffic to the server leaves. MP-QUIC paths that leave by another interface are in the server's capture only. A server captures on every interface its clients can come in by, up to 16: loopback, each one that has an address and, on Linux, those that only have a route, as on a Kubernetes node. It reads a macvlan or ipvlan through its NIC. A warning names any it leaves out. It looks for new ones every 10 seconds, so clients of a VPN that comes up later are in the capture too. Clients that use an interface with only an IPv6 link-local address, and no route to others, are not, unless `--server-address` names that interface. With an IPsec VPN that has no interface of its own, only the clients' packets are recorded, not the server's answers. A test that passes through the server's host to another server is recorded only on the interface with the default route.
- `--pcap FILE` writes one file instead, capped at `--pcap-max-size`, never rotated.

## PCAP analysis

Every capture netsplain writes (the client's automatic ring, a `--pcap` file, a server's ring) can be turned into per-flow findings that say what happened, where relative to the capture point, and what to check. The analysis reads packets only; it sends nothing, needs no libpcap and runs on every OS. Captures are headers only by default, and payload sizes come from each record's original length, so nothing is lost by that.

Analysers, each with findings of its own kinds:
- `tcp-loss`: retransmissions (fast, after a timeout, probes), spurious retransmissions, loss before this host apart from reordering on the path, capture gaps, zero-window and window-limited time, resets (also resets a box injected);
- `handshake`: SYN and SYN-ACK retransmissions, unanswered and refused connections, options not answered or not offered, clamped MSS, TCP Fast Open cookies and SYN data;
- `marking`: ECN negotiation, bleaching, CE marks and their echo, ECT(1) re-marking, QUIC turning ECN off, DSCP values alternating within a connection;
- `udp-seq`: netsplain UDP test datagrams that never reached the capture point (tail included), reordering, duplicates and queueing delay;
- `path-diff` (two captures only): MSS clamping, stripped options and SYN data, DSCP/ECN rewrites, hop counts, NAT, sequence rewriting, and loss between the two capture points.

One capture point places a problem before or after this host, never on a hop; the findings say so, and the other end's capture narrows it down.

**After a run** (`--pcap-analyze`, on by default): after each address's tests and investigations, the pass's own capture (automatic or `--pcap`, at most 256 MB) is analysed while it is still open. Warning and critical findings are printed under `PCAP ANALYSIS` after the summary and keep the capture's segments pinned; every finding and each analyser's per-flow detail is in `pcap_analysis[]` of `--json` and `--export-results`. Ctrl-C skips it. Findings never change the exit status.

**Offline**:
- `--analyze-pcap PATH` - Analyse a `.pcap`/`.pcapng` file, a rotating capture's `<set>.index.json` (all its segments) or a directory, print every finding and exit (`--json` prints only `{"pcap_analysis": [...]}`, `--export-results` writes it)
- `--analyze-pcap-peer PATH` - The other end's capture of the same flows (one file or index on each side), to show what changed between the two capture points
- `--analyze-pcap-from`, `--analyze-pcap-to` - Only packets in this window (RFC 3339)
- `--analyze-pcap-local ADDRS` - The addresses of the host that captured (default: this host's interface addresses, else inferred from TTLs); without either, findings name both endpoints

```bash
# Analyse the client's automatic capture of earlier runs (path as printed at the end of a run)
netsplain --analyze-pcap /tmp/netsplain_client_ipv4_20250101T070000Z-1.index.json

# Compare the client's capture with the server's capture of the same test, as JSON
netsplain --analyze-pcap client.pcap --analyze-pcap-peer server.pcap --analyze-pcap-local 192.0.2.50 --json
```

Not analysed: ICMP (not in the automatic capture filter) and QUIC's own loss and sequence, which QUIC encrypts. See [FEATURES.md](FEATURES.md#pcap-analytics-post-processors) for each analyser's evidence and limits.

## Kernel metrics (eBPF)

On Linux, `--use-bpf` asks the client's kernel what it did with the tests' own packets. It needs root, or CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN, and a 64-bit kernel with BTF (common distribution kernels have it).

```bash
sudo netsplain --client 192.168.1.10 --tcp --udp --use-xdp
```

`--use-xdp` gives everything `--use-bpf` does, plus the `XDP ingress` line.

```
IPv4 (10.9.0.2), Linux 7.3.4+deb13-amd64
  TCP smoothed RTT:  min 5.242 / mean 5.603 / max 25.723 ms (949 samples)
  Retransmitted:     97 TCP segments (0 SYN, 97 fast recovery, 0 loss recovery, 0 other)
  Queue delay:       c0: min 5.004 / mean 5.074 / max 9.618 ms (21616 buffers); 112 more not timed
  Dropped here:      239 packets: QDISC_DROP 128 (udp to server), QDISC_DROP 108 (tcp to server),
                     NO_SOCKET 3 (udp from server)
  XDP ingress:       c0: 19316 packets, 171324078 bytes from the server
```

- **Queue delay** is the wait in this host's own queue, and **Dropped here** lists packets this host discarded, with the kernel's reason. Loss that shows in the results but not here happened elsewhere.
- **Only the tests' flows** are counted: the server's address, the test ports and netsplain's own network namespace. Figures are totals, with no record of single packets.
- **A collector that cannot run** is listed under `Not available` with the reason, and the rest still report. Without privileges, or on another OS, the run prints one warning and goes on. The JSON (`bpf_metrics[]`) then says `available: false`, with no zeros in place of missing figures.
- **Translated addresses are not followed.** If this host rewrites the server's address (kube-proxy does this for a Kubernetes ClusterIP) or encrypts the packets with IPsec, queue delay, drops and the XDP count cannot see them, and the results list those three under `Not available`. The socket figures (RTT and retransmissions) usually still work. If the host rewrites only the UDP or QUIC ports, netsplain cannot tell, and the three figures leave that traffic out.
- **`--use-xdp` can slow a download.** The kernel does not merge received packets (GRO) on an interface while the XDP counter is attached, so a fast download costs more CPU. The results say when this applied; counting on loopback or a VLAN does not cause it. `--use-bpf` alone does not attach the counter.
- **Your XDP setup is left alone.** The counter passes every packet, does not attach over another XDP program, and is skipped where attaching would turn off LRO or hardware GRO, or where netsplain cannot check that (a container's ipvlan interface, for example). Everything detaches when netsplain exits, even if it is killed.

It sees this end only: on a download, the retransmissions are the server's. See [FEATURES.md](FEATURES.md#ebpfxdp-inline-metrics) for what each figure includes and which kernels were tested.

## Examples

### Baseline between two hosts
```bash
# Establish baseline performance between two hosts
netsplain --client production-server.example.com --tcp --tcp-fastopen --udp --parallel 4 --duration 30 --export-results baseline.json

# TCP Fast Open latency testing
netsplain --client production-server.example.com --tcp-fastopen --tls-fastopen --mtu-hint 1450 --duration 15 --export-results fastopen-baseline.json
```

### IPv4 and IPv6
```bash
# Test both IPv4 and IPv6 performance
netsplain --client dual-stack-server.example.com --tcp --use-ipv6 true --verbose
```

### Testing over TLS
```bash
# Server with your own certificate (the TLS listener is on by default; --use-tls makes it required)
netsplain --server --use-tls --tls-cert server.crt --tls-key server.key

# Client with TLS
netsplain --client secure-server.example.com --tcp --quic --use-tls
```

### QoS/DSCP policy validation
```bash
# QoS validation of the standard DSCP values
netsplain --client qos-server.example.com --qos --qos-mode full --export-results qos-compliance.json

# Test specific DSCP value (EF - Expedited Forwarding)
netsplain --client firewall.example.com --qos --qos-mode specific --qos-dscp 46 --verbose

# Default QoS sampling with regular traffic
netsplain --client router.example.com --qos --qos-mode default --tcp --udp
```

### Automation
```bash
# JSON output for automation
netsplain --client test-server --tcp --udp --qos --qos-mode full --json --export-results "results-$(date +%Y%m%d-%H%M%S).json"
```

## Exit codes

- `0` - every selected test produced a result
- `1` - no test produced a result, the `--json` or `--export-results` output could not be written, or there is a configuration error
- `2` - some selected tests failed; the failures are listed under `errors` in the JSON output and export
- `130` - the run was interrupted; the results collected so far are still printed and exported. The first Ctrl-C lets the running test finish, a second one stops it, and a third ends the process at once. SIGTERM stops the running test straight away

Detected problems and investigations never change the exit status.

## Measurement notes

- TCP sends are sized to the connection's MSS (TCP Fast Open and TLS Fast Open included), so few segments go out short. It is automatic and needs no flag.
- TCP throughput is reported from the bytes the server received over its receive window (the receiver's view, as iperf reports it). Bytes accepted by the local socket buffer but never delivered are not counted.
- The QUIC throughput test streams framed data continuously; the server acknowledges each frame and the reported latency/jitter is the per-frame round trip measured while the pipe is full (latency under load). Peers that do not support the streaming protocol are reported as incompatible.
- UDP data packets carry a send timestamp, from which the server derives RFC 3550 interarrival jitter for the UDP results table. Clock synchronisation is not required.
- The end-of-test UDP control packet is padded to 512 bytes. The server does not answer control packets under 400 bytes, and never sends an address more than 1.5 times the bytes it has received from it (QUIC allows 3 times), so there is little to gain by forging someone else's address to have the replies sent there.
- Bufferbloat: an API request that sets neither `uplink` nor `downlink` loads the uplink only.
- The REST API rejects durations above 3600 s and payload sizes above 64 MiB.

## Development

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

CI uses GitHub-hosted Linux, Windows, and macOS runners. Live capture smoke
tests run on Linux and macOS. Windows live capture requires a separate Npcap
installation; tests that need it skip when Npcap is unavailable.

## Licence and trademarks

First-party code is licensed under [Apache-2.0](LICENSE), except the eBPF
programs in `pkg/bpfmetrics/bpf/`, which are licensed under MIT.
Third-party components and any
files with separate licence notices remain subject to their respective
terms.

The Apache licence does not grant general permission to use IQ Hive
trademarks. See [Trademarks](TRADEMARKS.md).

See [Contributing](CONTRIBUTING.md) for contribution terms and guidance.
