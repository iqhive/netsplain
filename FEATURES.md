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
| TCP Fast Open (TFO) | COMPLETED | Reduce connection latency; compare vs normal TCP. The plain TCP and TLS tests dial with TFO too | pkg/client, pkg/server, pkg/api | --tcp-fastopen, --tls-fastopen, --use-tcp-fast-open, --mtu-hint; API `no_fast_open` |
| TCP Fast Open Diagnostics & Investigations | COMPLETED | Per-stream TFO status, cheap problem detectors, and investigations that find where on the path TFO breaks and how often | pkg/client/{fastopen_probe,tcp_dial,tcp_stream_diag,fastopen_detect,investigate*}.go, pkg/common/{diagnostics,investigation,tcpinfo*,hoststats*,syn,stats_ci,display_investigation}.go, pkg/server (probe info, server_conn) | --investigate, --use-tcp-fast-open; API `investigate`, `POST /api/investigate` |
| UDP Performance Testing | COMPLETED | Measure bandwidth, loss (never-arrived / out-of-order / payload corruption), jitter | pkg/client, pkg/server | --udp, --udp-packet, --udp-bandwidth |
| QUIC Protocol Testing | COMPLETED | Test HTTP/3 transport with TLS 1.3 | pkg/client, pkg/server | --quic, --duration |
| Bidirectional Throughput (Up/Down) | COMPLETED | Measure the download direction (server to client) on the same connection right after the upload leg, for TCP, TCP/TLS Fast Open, UDP and QUIC; never combined into one figure | pkg/client/{tcp,udp,quic}_download.go, pkg/server/{tcp,udp}_download.go, pkg/server/quic.go, pkg/server/download_limits.go, pkg/common/{frame,udp,display_direction}.go | --one-way (default false = bidirectional); API `one_way` |
| Congestion Control Reporting | COMPLETED | Name the congestion control algorithm of each throughput leg's sender (client on Up, server on Down), with how it was learnt | pkg/common/{congestion*,display_congestion}.go, pkg/client/congestion.go, pkg/server/congestion.go | automatic; JSON `congestion_control`, `bb_congestion_uplink`/`bb_congestion_downlink`, `server-info.congestion` |
| MTU Discovery | COMPLETED | Find optimal path MTU with MSS hinting | pkg/client, pkg/common, pkg/api | --mtu-discovery, --mtu-hint |
| Bufferbloat Testing | COMPLETED | Compare baseline vs under-load latency and jitter | pkg/client, pkg/common, pkg/api | --bufferbloat, --bb-duration, --bb-probe-hz, --bb-bandwidth, --bb-packet |
| QoS/DSCP Validation | COMPLETED | Verify DSCP marking/remarking and treatment | pkg/common, pkg/client, pkg/server, pkg/api | --qos, --qos-mode, --qos-dscp, --qos-bandwidth, --num-dscp-packets |
| IPv4/IPv6 Dual Stack | COMPLETED | Resolve and test both IP versions | pkg/config/config.go | --use-ipv6 |
| TLS/SSL | COMPLETED | Encrypt tests (TCP, QUIC) and TLS Fast Open; the server's TLS listener is on by default | pkg/client, pkg/server, pkg/api | --tls-listener, --use-tls, --tls-cert, --tls-key, --tls-session-resume |
| Result Export (JSON) | COMPLETED | Export machine-readable results | pkg/common, pkg/config | --json, --export-results |
| Configuration Management | COMPLETED | Rich config via cfggo, autosave | pkg/config/config.go | all flags, netsplain.json |
| REST API + Auth | COMPLETED | Programmatic control with API keys, rate limit, audit log | pkg/api/api.go, pkg/auth/auth.go | --api-address, --api-key, --api-rate-limit, --api-audit-log, --api-admin-key |
| Interactive CLI UI (TUI) | COMPLETED | Terminal UI for selecting and running tests with live progress | pkg/ui/ui.go | --cli-ui |
| PCAP Capture & Export | COMPLETED | Auto-filtered live capture and PCAP export with ring buffer | pkg/pcap/*.go | --pcap, --pcap-filter, --pcap-buffer-size, --pcap-max-size, --pcap-auto |
| Enhanced Display & Monitoring | COMPLETED | Real-time performance updates with interval stats | pkg/common | --enhanced-display, --monitoring-interval, --mode |
| DNS Testing | COMPLETED | Measure DNS query performance | pkg/api/api.go, pkg/client | --dns and related flags |
| HTTP Testing | COMPLETED | Measure HTTP(S) request performance | pkg/api/api.go, pkg/client | --http and related flags |
| CI/CD Cross-Platform | COMPLETED | Builds for Linux, Windows, macOS | .github/workflows, README | N/A |
| Impairment Injection (Portable netem-like) | COMPLETED | Emulate loss, delay, jitter, reordering on UDP tests to test app resilience | pkg/client/impair.go, pkg/common/impair.go, pkg/config/config.go | --impair loss=0.5%,delay=50ms,jitter=10ms,reorder=0.1% |
| Scheduled/Continuous Testing with Trend Storage | COMPLETED | Run TCP/UDP tests on a repeating interval and store results for trends and SLO monitoring | pkg/trend/trend.go, pkg/api/schedule.go, pkg/config/config.go | --store <path>, /api/schedule/create\|list\|delete\|results\|metrics |
| ML-based Anomaly Detection & Alerts | COMPLETED | Learn a per-job baseline from trend history and POST a webhook alert when a run deviates from it | pkg/anomaly/anomaly.go, pkg/api/schedule.go, pkg/config/config.go | --anomaly-alert, --alert-webhook, --anomaly-threshold |

## Detailed Feature Descriptions

### TCP Throughput Testing
- Purpose: Measure TCP throughput across small/medium/large transfers; tune buffers and parallel connections to find capacity and behavior under different conditions.
- Developer notes:
  - Areas: pkg/client (TCP execution), pkg/server (TCP listener), pkg/common for result types.
  - API: RunTCPTest in pkg/api/api.go.
  - Flags: --tcp, --duration, --parallel, --tcp-buffer, --one-way (see Bidirectional Throughput).
  - Verification: Average throughput equals total bytes / total duration; median kept separate if present. The top-level figures are always the upload leg; the download leg is the nested `download` object.

### TCP Fast Open (including TLS Fast Open)
- Purpose: Reduce time-to-first-byte by sending data with SYN; measure improvement vs traditional handshake. TFO is not TLS-only: the plain TCP test (`--tcp`) and the TLS TCP test (`--use-tls --tcp`) dial every stream with TCP_FASTOPEN_CONNECT by default, so the request (or the ClientHello) rides in the SYN, next to the dedicated `--tcp-fastopen`/`--tls-fastopen` tests.
- Behaviour:
  - TFO is used unless `--use-tcp-fast-open=false`, the request's `NoFastOpen` (API `no_fast_open`), the platform (Linux-only client support) or the startup probe (SYN data not acknowledged, or the SYN retransmitted) rules it out. A probe that only saw no cookie does not turn it off: a cookie request costs nothing and keeps collecting evidence.
  - The startup probe (`probeFastOpen`, cached per address per client) sends `{"type":"probe","want-info":true}` on two TFO connections; a server supporting diagnostic replies answers with its readiness (`ServerInfo`: protocol version, `net.ipv4.tcp_fastopen`, which listeners have TFO, TLS port, capabilities, and the probe's own SYN as received); a ready-only `{"status":"ready"}` reply leaves diagnostics unavailable. The CLI prints one readiness line per address.
  - The dedicated tests stay. When their detection fails they fall back to the plain path with `NoFastOpen`, so the result carries no `fast_open_attempted` and the CLI reports it as a plain result with a warning.
  - The default CLI test set includes the TLS Fast Open test even without `--use-tls`; against a server without a TLS listener (for example, `--tls-listener=false`) it is skipped with a message rather than failed. The client checks the TLS listener status in the server’s probe reply, so another service holding the TLS port is not tested by mistake.
- Result model: `fast_open_attempted`/`fast_open_successful` on the aggregate (the latter is the kernel's TCPI_OPT_SYN_DATA verdict on Linux), `fast_open_streams`/`fast_open_used_streams`/`fast_open_stalled_streams` counts, and `tcp_streams[]` with one `TCPStreamDiag` per stream (dial facts, SYN payload size, ready time, early-response flag, the client's TCP_INFO and the server's view). The tables show a `Fast Open` row (`used k/n`, `not used (<reason>) 0/n`, `STALLED s/n`, `n/a (platform)`) only when a stream tried TFO, so goldens and non-TFO output are unchanged.
- Developer notes:
  - Client: `pkg/client/tcp_dial.go` (`fastOpenDialEnabled`, `dialTCPTestConn`, `writeTestRequest`: with TFO the first write is the connect, bounded like the dial), `tcp_stream_diag.go` (`captureTCPStreamDiag`, `applyStreamDiag`), `fastopen_probe.go` (`probeFastOpen`, `FastOpenReadiness`, `DescribeFastOpenReadiness`), `tcp_aggregate.go` (`applyFastOpenAggregate`), `tls_reachability.go` (`CheckTLSReachability`). Kernel readers: `pkg/common/tcpinfo*.go` (TCP_INFO incl. window scales and `tcpi_fastopen_client_fail`).
  - Flags: --tcp-fastopen, --tls-fastopen, --use-tcp-fast-open, --mtu-hint, --tls-session-resume.
  - Verification: `pkg/client` (`TestPlainTCPTestDialsFastOpen`, `TestPlainTCPTestWithoutFastOpen`, `TestTLSTestDialsFastOpen`, `TestFastOpenTestFallbackDisablesTFO`, `TestProbeFastOpen*`, `TestDescribeFastOpenReadiness`, `TestFastOpenDialEnabled`, `TestDialTCPTestConn`, `TestCheckTLSReachability`, `TestApplyFastOpenAggregateStreams`, `TestStartupTFO_*`); `pkg/common` (`TestFastOpenStatus`, `TestTCPTableFastOpenRow`, `TestEnhancedFastOpenStreams`, the one-way goldens); `cmd/netsplain` (`TestSelectClientTests`, `TestLabelFastOpenResultFallback`, `TestNoteFastOpenStall`).

### TCP Fast Open Diagnostics and Investigations
- Purpose: Diagnose, report and help fix networks that mishandle TCP Fast Open: find where on the path it breaks and what share of connections it hits.
- Value: A middlebox that mishandles TFO (for example one that loses the window scale when the server answers before the client's handshake ACK has passed it) collapses a share of uploads to well under 1 Mbps while plain TCP is fine. Ordinary throughput tests either never see it (no TFO) or report it as random slowness.
- Behaviour:
  - Detectors (no traffic) read the probe, the per-stream diagnostics and this host's TCP counters after each address's tests. Host-configuration kinds (`client-disabled`, `server-disabled`) carry a fix hint only; path kinds (`cookie-never-granted`, `syn-data-dropped`, `kernel-blackhole`, `stall-after-handshake`) trigger the investigation. The stall problem fires only when TFO streams stall and plain streams do not (or there are none, which its summary says), so ordinary path loss is not blamed on TFO. On kernels before Linux 6.7, which do not count RTOs in TCP_INFO, the stall rule uses the retransmitted share with a collapsed cwnd/ssthresh instead. The host-wide `TCPFastOpenActiveFail` counter only corroborates a per-connection SYN-data verdict: netsplain's own probes bump it. Nothing is reported for an address where no TCP/TLS test ran.
  - Investigations run after an address's tests: in the CLI and TUI automatically when a path problem was detected (`auto`), every mode with `--investigate` (`all`); API and scheduler requests default to `off`. Each (address, mode) runs at most once per client within a 2-minute budget per address; Ctrl-C stops them. Modes: `tfo-path` (auto-triggered), `mss-clamp` and `dscp-map` (forced only, wrapping the existing tests). Every technique reports ran/skipped/unavailable with a reason.
  - `tfo-path` layers randomised TFO vs plain trials (failure rates with Wilson 95% intervals and a one-sided Fisher test), mechanism arms (request split, delayed handshake ACK, cookie only, no cookie), localisation (TTL-limited SYN walk with IP_RECVERR, a handshake-ACK TTL test, the server's view, privileged pcap race timing, tcp_metrics), flow stickiness, and a verdict with fixes.
- Output: the CLI prints `DETECTED PROBLEMS` and `INVESTIGATIONS` after `TEST RESULTS SUMMARY`; `--json`/`--export-results` carry `problems[]` and `investigations[]` (`TestSummary.Problems`/`Investigations`, `MultiTestResults.Problems`/`Investigations`), separate from `results` so they never collide with a test of the same type and change neither `Total tests` nor the exit status. The TUI shows `Problems` and `Investigations` sections after the grouped results.
- API: `no_fast_open` on `/api/test/tcp`, `/api/test/full` and scheduled jobs; `investigate` (`off`|`auto`|`all`) on `/api/test/full` and scheduled TCP jobs; `POST /api/investigate` returns `{problems, investigations}`.
- Limitations: TFO client support and the TTL/pcap techniques are Linux-only; the device location is inferred, not verified on the device; the stall is a race, so its rate depends on server speed and client load and is always reported with a confidence interval; server-assisted evidence needs a server that reports socket diagnostics; investigations send real traffic (up to about 60 MB per address).
- Developer notes:
  - Contract: `pkg/common/diagnostics.go`, `investigation.go`, `types.go` (`TCPStreams`, `ServerConn`, `Investigation`, `NoFastOpen`, `Investigate`, `Problems`, `Investigations`). Engine: `pkg/client/investigate.go` (registry, `RunInvestigations`, `DetectProblems`), `fastopen_detect.go`, `investigate_tfo.go`, `investigate_modes.go`. Rendering: `pkg/common/display_investigation.go`. CLI: `cmd/netsplain/main.go` (`investigateAddress`, `printFastOpenReadiness`, `selectClientTests`); TUI: `pkg/ui/ui.go` (`formatInvestigationSections`).
  - Verification: `pkg/client` (`TestRunTestsWithRequestInvestigations`, the investigation and detector tests), `pkg/ui` (`TestResultsViewShowsProblemsAndInvestigations`), `cmd/netsplain` (`TestInvestigationReason`).

### UDP Performance Testing
- Purpose: Measure bandwidth, loss, jitter for real-time profiles.
- Developer notes:
  - API: RunUDPTest in pkg/api/api.go.
  - Flags: --udp, --udp-packet, --udp-bandwidth, --one-way (see Bidirectional Throughput).
  - Result model: the receiver splits every anomalous datagram into three disjoint buckets, one bucket per datagram. NEVER ARRIVED (`PacketsLost`, JSON `packets-lost`) counts sequence numbers that never arrived, each missing number once (a gap of N adds N). OUT OF ORDER (`PacketsReordered`, JSON `packets-reordered`) counts arrivals behind the high-water mark; a late datagram that fills a gap already counted as never-arrived moves one count from that bucket to this one, so it is never double-counted. CORRUPTED (`PayloadCorrupted`, JSON `payload-corrupted-packets`) counts datagrams that arrived but whose stamped payload CRC32 did not match. `Packet Loss` = never-arrived + out-of-order + corrupted, and `Packet Loss (%)` = that sum / the sender's claimed sent count. Because a reordered or corrupted datagram still arrives, `PacketsReceived` is no longer `PacketsSent - PacketLoss` and must not be read as such.
  - Report rows: the CLI UDP table always shows four rows — `Packet Loss (%)`, `Never Arrived (pkts)`, `Out of Order (pkts)`, `Corrupt (pkts)` — so a clean run reads 0/0/0 instead of hiding the evidence and a nonzero loss can be read back into its causes at a glance. The TUI keeps the same buckets per leg: `Loss up/down: a%/b% (lost N/M, ooo N/M, corrupt N/M)` on a bidirectional run, or `Loss: a% (lost N, ooo N, corrupt N)` for a `--one-way` run.
  - Wire and JSON: `packets-lost`, `packets-reordered` and `payload-corrupted-packets` carry disjoint UDP anomaly counts. Upload uses the top-level result; download uses its nested `download` object.

### QUIC Protocol Testing
- Purpose: Measure HTTP/3 transport behavior.
- Developer notes:
  - Client/server QUIC implementations under pkg/client and pkg/server. Wire protocol version 1 (length-framed, 16-byte frame header shared with the TCP download); peers that send a different protocol identifier are rejected with application error 1.
  - Flags: --quic, --one-way (see Bidirectional Throughput).

### Bidirectional Throughput (TCP, TCP Fast Open, TLS Fast Open, UDP, QUIC)
- Purpose: Report the download direction (server to client) next to the upload direction (client to server) as two independent capacity figures, so asymmetric links, one-way policers and half-duplex paths are visible instead of hidden behind a single upload number.
- Value: One run answers "how fast is it each way?" without a second host, a second listener or a firewall change: the download rides the connection the client already established.
- Behaviour:
  - Default: bidirectional. Every TCP (plain and TLS), TCP Fast Open, TLS Fast Open, UDP and QUIC throughput test runs its upload leg first, then the server becomes the sender on the same client-established TCP connection / connected UDP 5-tuple / QUIC stream for a second, independently timed leg (sequential reversal, not concurrent flows, so each leg gets the whole link). The client never opens a listener, so the NAT/firewall state created by the upload carries the download. Wall time per test is therefore about twice `--duration` (UDP adds one control round trip).
  - `--one-way` (config key `one-way`, API/JSON `one_way`; default `false`) restores upload-only behaviour with byte-identical console output (golden-tested in `pkg/common/testdata/*_oneway_golden.txt`).
  - Each leg is measured by its receiver: upload = server-counted bytes over the server's window, download = client-counted bytes over the client's receive window. Nothing anywhere computes or prints a combined up/down figure: not the CLI tables, the enhanced view, the TUI, the JSON, the trend store nor the Prometheus gauges. `TestRenderedOutputNeverCombinesDirections` (pkg/common) checks this reflectively for every float field of a result, and `cmd/netsplain`'s `TestBidirectionalRunSummary` repeats it on a whole-run summary.
  - Download length is fixed and server-timed (no server-side plateau detection: a client cannot steer a server-driven early stop, and client-supplied tunables on the server would be attack surface). The client asks for `TestRequest.DownloadDurationSeconds()`, which is `--duration`, or `min(--duration, --max-time-to-plateau + --run-after-plateau)` in `--mode auto`, so auto mode shortens both legs symmetrically; the server clamps it to [1, 3600] s.
- Result model and JSON: one `TestResult` per (type, size, address); `TestSummary.results` and every `/api/test/*` response keep their shape. The top-level fields are the upload leg and carry `"direction":"upload"`; the download leg is nested as `"download": {...}` with `"direction":"download"`, the same `type`, `address`, `size` and `parallel` (`TestResult.SetAddress`/`SetType` keep both legs in step), and per-leg semantics for the shared fields: `bytes-sent` is what the sender put on the wire (client up, server down), `bytes-received` what the receiver counted, `request_size_bytes` the sender's payload unit (upload payload size; TCP frame payload length, the granted UDP datagram size, or 65536 for QUIC on the download), `tcp-send-buffer-kb`/retransmission fields describe the server socket on the download (`tcp_retransmit_method: "tcp_info (server)"` on Linux), UDP loss, reordering and payload corruption are counted by the client on the download as the three disjoint buckets described under UDP Performance Testing (`packets-lost`, `packets-reordered`, `payload-corrupted-packets`; `packets-received` counts every datagram that arrived, including reordered and checksum-failed ones, so it is not `packets-sent` minus loss), QUIC latency/jitter on the download are the server's round trips of its own frames, and `interval_metrics` carry `bytes_received`/`packets_received` instead of `bytes_sent`/`packets_sent`. A failed download leaves `download` absent and sets `"download_error"` (the upload figures stay valid; every message contains "download", a refusal contains "busy"); a one-way run has neither key. `download.aborted` is `"liveness-stopped"` (UDP: no keepalive for 3 s), `"write-stalled"` (TCP: a server write made no progress for 10 s) or `"cancelled"` (UDP: the server was stopping, or the client's Done after an idle gap reached a server still sending) when the server ended the leg early; the figures then cover the window that was measured. `download.time-to-first-byte-ms` is measured from the moment the client asked the server to start sending (the decoded upload result for TCP/QUIC, the first Go for UDP). `download.download` is never set.
- Console and TUI: each table shows a `<Size> Up (<upload unit>B)` and a `<Size> Down (<download unit>B)` column per size and ends with `Directions: Up = client to server, Down = server to client, measured sequentially`; a failed download renders `failed` in every cell of its column plus a `<Size> download: failed (<error>)` footnote; TCP "Data Transferred" and "Average Speed" read bytes sent for Up and bytes received for Down; the "TCP Send Buffer (KB)" row shows the client socket in Up and the server socket in Down (`(server default)`). The enhanced view repeats its throughput/retransmission/timing/interval blocks as `(UPLOAD)` and `(DOWNLOAD)`. Progress lines read `[TCP LARGE UP] ... | 1.20 GB` for the upload leg and `[TCP LARGE DOWN] ... | recv 1.20 GB` for the download leg on a bidirectional run (the CLI stamps the upload label; a `--one-way` run uses the `[TCP LARGE]` line), and the phase banners say `Running TCP tests (upload + download)...` or `(upload only)...`. The TUI prints `Large Up` / `Large Down` rows (a failed download reads `failed`) and `Up: X, Down: Y` / `Loss up/down: a%/b%` summaries; its per-size merge of dual-stack results is applied within one (size, direction) only.
- Wire protocol (breaking protocol changes):
  - TCP (all four variants) and QUIC: the init line includes `"mode":"bidir"` and `"download-duration":N` (both omitted when one-way; bufferbloat uses its own `"mode":"download"`). After the upload result the server sends length-framed data (16-byte header: uint32 length, uint32 flags, uint64 sender timestamp; the shared `common.Frame` layout), then an End frame (`FrameFlagEnd`) and a result frame (`ResultMarker` + JSON, at most 1 MiB) with the server's view of the leg, then half-closes (TCP) or closes the stream (QUIC). The TCP frame payload is `256 KiB - 16` bytes, MSS-aligned on Linux; the QUIC frame is 64 KiB and the client acknowledges each one (16 B: receive time + echoed timestamp, which is how the server measures its round trips), then writes its own result frame before reading the server's, as the ordered barrier that guarantees every acknowledgement was consumed. A refused download is a single End frame flagged `FrameFlagEnd|FrameFlagRefused` and no result frame. The server never sizes a buffer from a client-supplied number.
  - UDP: a token handshake on the client's connected socket, dispatched before any upload bookkeeping so it can never touch the upload counters: 512 B Request (bandwidth, datagram size, duration, random nonce) -> 32 B Challenge (random 64-bit token, echoed nonce, granted bandwidth/duration; bandwidth 0 = refused) -> 512 B Go (token + nonce, compared in constant time, accepted only from the address:port that asked and within 10 s; this is where a download slot is taken, so a forged Request can never consume admission capacity, and a Go that finds no slot is answered with a 48 B End carrying the busy status, which the client reports as `download refused by server (busy)`) -> paced data datagrams in the standard layout (server clock timestamps, CRC32, random payload) while the client sends a 32 B keepalive every 500 ms (3 s without one stops the stream) -> 48 B End record x3 (packets/bytes sent, send window, status ok/refused-busy/liveness-stopped/cancelled) -> 512 B Done from the client, answered with the identical End record (duplicates get identical bytes; a Done while the stream is running cancels it). Anti-amplification: every reply to an unvalidated source is strictly smaller than the datagram that elicited it, controls under 400 B are dropped, bulk data flows only after the token echo, a repeated Request with the same nonce returns the same token and starts nothing, and sessions that sent QoS/burst traffic are never granted a download. `Stop()` cancels every sender and waits for them after closing the socket, so the port rebinds immediately. The `TestResult` each side reports carries the packet details as three disjoint keys (`packets-lost`, `packets-reordered`, `payload-corrupted-packets`); the mixed `corrupted-packets` aggregate is not supported, and `packets-received` includes reordered and checksum-failed arrivals.
  - Caps, shared by TCP, UDP and QUIC in `pkg/server/download_limits.go`: 128 concurrent downloads per server and 32 per source IP (so `--parallel` above 32 from one host gets `download refused by server (busy)`); UDP grants are clamped to [1, 10000] Mbps, [20, 65507] B datagrams and [1, 3600] s. Fixed-length legs, per-write deadlines (10 s TCP, 15 s QUIC) and the 3 s UDP liveness rule bound every server-side sender.
- API, scheduler, trend, anomaly: `one_way` (bool, default false) on `POST /api/test/tcp`, `/udp`, `/quic`, `/tcp_fastopen`, `/tls_fastopen`, `/full` and `/api/schedule/create`; `API.RunTCPTest`, `RunUDPTest` and `RunFullTest` take a trailing `oneWay bool`. Responses are one `TestResult` (with the nested `download` or `download_error`) or one `TestSummary`. A scheduled bidirectional run is budgeted `2*duration+40 s` (`duration+30 s` one-way); `trend.Record` includes `HasDownload` and the `Down*` metrics (per-leg CSV columns, see Scheduled/Continuous Testing); `/api/schedule/metrics` labels its value gauges with `direction="upload"` and, when the latest run measured one, `direction="download"`; anomaly detection scores the `download_*` metrics only from runs that have a download, so one-way history never pollutes a download baseline.
- Developer notes:
  - Client: `pkg/client/tcp_download.go` (`downloadTCPStream`, `runTCPDownloadLeg`, `attachTCPDownload`), `tcp_sampler.go` (`runRateSampler`, one series per leg), `tcp_aggregate.go` (`aggregateTCPStreams`, called once per direction), `udp_download.go` (`runUDPDownloadLeg`, `receiveUDPDownload`), `quic_download.go` (`runQUICDownloadLeg`). Server: `pkg/server/tcp_download.go` (`tcpDownloadPhase`), `udp_download.go` (`handleUDPDownloadControl`, `runUDPDownloadSender`), `quic.go` (`quicDownloadPhase`), `download_limits.go` (`acquireDownloadSlot`). Shared: `pkg/common/frame.go`, `udp.go` (`UDPReceiveStats`, the M1..M6 builders/parsers, pacing), `tcp_sock*.go`, `display_direction.go` (`directionColumns`), `types.go` (`Direction`, `TestResult.Download/DownloadError/Aborted`, `SetAddress`, `SetType`, `DownloadDurationSeconds`). CLI: `cmd/netsplain/main.go` (`stampResultAddresses`, `labelFastOpenResult`, `throughputLegs`, `legProgress`).
  - Design decisions worth knowing: the download reuses the client-established channel because every existing end-of-upload signal is one-directional (TCP half-close, QUIC End frame, UDP control exchange), the two legs are nested rather than emitted as two entries so every per-size map and the TUI's per-size merge still see one result per size, and the UDP download is refused for QoS/burst sessions so a grant can never travel with a multi-KB QoS result.
  - Test wall time roughly doubles wherever a real throughput run happens: `go test -race ./pkg/client/` is about 2.5 min, `./pkg/server/` about 45 s and `./pkg/api/` about 55 s.
- Verification: `pkg/common` (`TestOneWayPlumbing`, `TestTestResultJSONShape`, `TestUDPDownloadMessagesRoundTrip`, `TestUDPReceiveStatsObserve`, `TestDisplayTCPResultsUpAndDownColumns`, `TestDisplayFailedDownloadColumn`, `TestDisplayOneWayIsByteIdenticalToGolden`, `TestRenderedOutputNeverCombinesDirections`, `TestPrintProgressDirectionLabel`); `pkg/server` (`TestTCPBidirFramedDownloadAfterUploadResult`, `TestTCPBidirTimerPathDrainsClientTail`, `TestTCPBidirRefusedWhenSlotsExhausted`, `TestUDPDownloadRequestElicitsExactlyOneSmallReply`, `TestUDPDownloadNeverStartsWithoutTokenEcho`, `TestUDPDownloadGoFromOtherPortIgnored`, `TestUDPDownloadGoThenStream`, `TestUDPDownloadStopsWithoutKeepalive`, `TestUDPDownloadClampsAndCaps`, `TestUDPDownloadRefusedForQoSSession`, `TestStopEndsUDPSendersAndFreesPort`, `TestQUICBidirSecondResultFrame`, `TestQUICOldProtoRejected`, `TestQUICBidirRefusedWhenSlotsExhausted`); `pkg/client` (`TestTCPBidirectionalDirectionsAreIndependent`, `TestTCPBidirectionalAgainstLocalServer`, `TestTCPOneWayHasNoDownload`, `TestTCPDownloadRefusedReportsError`, `TestTCPBidirAutoModeShortensBothLegs`, `TestSetContextCancelsDuringDownload`, `TestUDPBidirectionalAgainstLocalServer`, `TestUDPDownloadFakeServerLoss`, `TestUDPDownloadEndLostFallsBack`, `TestQUICBidirectionalLatencyBothDirections`, `TestQUICOneWay`, `TestSetContextCancelsDuringQUICDownload`); `pkg/ui` (`TestFormatThroughputTableUpDownRowsNotAveraged`, `TestFormatResultUpDown`); `pkg/api` (`TestTestEndpointsBidirectionalByDefault`, `TestFullTestEntriesCarryDownload`, `TestScheduledRunBudgetWidensForBidirectional`, `TestScheduleMetricsDirectionLabels`); `pkg/trend` (`TestCSVStoreRoundTripsDownloadColumns`, `TestFromResultDownloadLeg`); `pkg/anomaly` (`TestDetectFlagsDownloadDropWhileUploadFlat`, `TestComputeBaselineIgnoresOneWayRunsForDownloadMetrics`); `cmd/netsplain` (`TestBidirectionalRunSummary`: one `results[]` entry per (type, size) each with `download`, `Up (`/`Down (` columns and the footer once per table, no combined figure, `--json` round trip; `TestBidirectionalTablesPerAddress`, `TestLabelFastOpenResultRelabelsDownload`, `TestThroughputLegsAndProgressLabel`).

### Congestion Control Reporting
- Purpose: Say which congestion control algorithm produced each throughput figure. Congestion control governs only the sender, so the upload leg reports the client's algorithm and the download leg the server's; a bbr server and a cubic client give very different down and up curves on the same path.
- Behaviour:
  - Every value is a `common.CongestionControl{algorithm, side, source, detail, streams}`. `side` is `client` or `server`; `source` is `socket` (read from the measuring socket), `system-default` (a host sysctl), `inferred` (OS build or an unreviewed library version), `library` (fixed by the QUIC library at a reviewed version) or `unknown` (`detail` says why).
  - TCP and TLS (plain, TCP Fast Open, TLS Fast Open): Linux and FreeBSD read `getsockopt(IPPROTO_TCP, TCP_CONGESTION)` on each stream's socket at the end of its upload (through `common.TCPConnOf`, so TLS too); the leg merges its streams (`mixed` with per-algorithm counts when they disagree). The server reads its own socket for the download leg and its `server_conn`. macOS reports the XNU default (`net.inet.tcp.use_newreno`, `l4s`, `l4s_developer`) as `system-default`; Windows infers CUBIC from build 16299 on (`inferred`); other platforms report `unknown`.
  - Bufferbloat: the TCP/TLS load's sockets give the uplink value; the downlink value comes from two extra string keys in the server's download-mode ready ack (`congestion-control`, `congestion-control-source`); a UDP load reports none.
  - Older servers send nothing: the client shows a TCP/TLS download as `unknown (old server)` (`{"side":"server","source":"unknown","detail":"older server"}`) and a QUIC download as `newreno? (server)` (inferred). No protocol version bump: every field is additive and omitempty, and the ready ack stays a string map, so older clients are unaffected.
- Developer notes: `pkg/common/congestion.go` (types, `Cell`, `MergeCongestion`, `LocalTCPCongestion`), `congestion_sock_{unix,other}.go`, `congestion_host_{linux,freebsd,darwin,windows,other}.go`, `congestion_quic.go`; client `pkg/client/congestion.go` (`quicUploadCongestion`, `quicDownloadCongestion`, `oldServerTCPCongestion`) plus `tcp_stream_diag.go`, `tcp_aggregate.go`, `tcp_upload.go` and `bufferbloat.go`; server `pkg/server/congestion.go` (`annotateQUICCongestion`, `congestionHostInfo`, `tcpCongestionAck`) plus `conninfo.go`, `tcp_download.go` and `serverinfo.go`; display `pkg/common/display_congestion.go`; CLI `describeCongestionReadiness` in `cmd/netsplain/main.go`; TUI `congestionSummaryLine` in `pkg/ui/ui.go`.
- Limitations: macOS and Windows have no per-socket query, so their values are defaults or inferences (macOS L4S/Prague and LEDBAT connections, Windows Datacenter/DCTCP or BBR2 templates are not visible; the macOS sysctls and the Windows build cut-off were taken from source and Microsoft posts, not run on those systems). Linux defaults are per network namespace, so the socket read is what counts. QUIC values come from the library version, with no cwnd or state. Older servers cannot report (203.0.113.50 runs bbr but reads `unknown (old server)`). Trend CSV stores record no congestion control (the store's column count is strict).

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
- Behaviour: the server listens for TLS-over-TCP tests on `--tls-port` by default (`--tls-listener`, default true), with TCP Fast Open like the TCP port and an in-memory self-signed certificate (shared with QUIC) unless `--tls-cert`/`--tls-key` are given. If the optional listener cannot open, the server warns and keeps serving TCP/UDP/QUIC; `--use-tls` makes it required. On the client, `--use-tls` runs the TCP test over TLS (with TFO, the ClientHello in the SYN). `POST /api/server/start` opens the TLS listener unless `use_tls` or `tls_listener` is explicitly false.
- Developer notes:
  - TLS config via flags; QUIC uses TLS 1.3.
  - Flags: --tls-listener, --use-tls, --tls-cert, --tls-key, --tls-verify-cert, --tls-session-resume.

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

### Impairment Injection (Portable netem-like)
- Purpose: Emulate loss, delay, jitter and reordering on UDP throughput tests to validate application behavior under adverse network conditions.
- Value: Exercise resilience against a lossy, high-latency, jittery or reordering-prone link without any OS-specific tooling (no Linux tc/netem, no admin privileges) — works identically on every platform NetSplain runs on.
- Developer notes:
  - `pkg/common/impair.go`: `ImpairmentConfig` and `ParseImpairment`, parsing a comma-separated spec (`loss=0.5%,delay=50ms,jitter=10ms,reorder=0.1%`); percent fields accept a trailing `%` or a bare number, duration fields accept anything `time.ParseDuration` understands or a bare number of milliseconds.
  - `pkg/client/impair.go`: `udpImpairment` applies the config to the client's own outgoing UDP packets. Loss is a silent drop before the write (the caller still counts the packet as sent, matching a real link dropping it after the sender's socket accepted it). Delay and jitter are applied through a single ordered queue (not one timer per packet), so a plain fixed delay does not scramble packet order the way independent timers did. Reordering pushes a percentage of packets past several packets sent right behind them via an independent timer. `stop()` blocks until every queued or in-flight packet has actually been written, so the final control packet's sent-count and the connection's close both wait for the tail instead of silently losing it.
  - Wired end-to-end: `--impair` (pkg/config/config.go) → `common.RequestConfig.RequestImpair()` → `TestRequest.ImpairSpec` (pkg/common/types.go) → parsed and applied in `runUDPTestSingleAddress` (pkg/client/client.go). Validated at startup by `Config.Validate()`, so a malformed spec fails fast with a clear error instead of at test time.
  - Flag: `--impair loss=0.5%,delay=50ms,jitter=10ms,reorder=0.1%` (any subset of the four terms; omit for no impairment). Applies to the client-sent datagrams of `--udp` tests, i.e. the upload leg; the download leg is sent by the server and is never impaired, and TCP/QUIC/other test types are unaffected.
  - Verification: `pkg/common/impair_test.go` (spec parsing, including rejecting invalid input) and `pkg/client/impair_test.go` (loss drops every packet at 100%, delay actually delays arrival, a plain delay preserves packet order, `stop()` waits for the queue to drain before returning).

### Scheduled/Continuous Testing with Trend Storage
- Purpose: Run a TCP or UDP test repeatedly on a fixed interval and keep every run's result, so throughput/loss/jitter/latency trends and regressions are visible over time instead of only ever showing the single most recent run.
- Value: Detect regressions between deploys or over days/weeks; feed capacity planning; scrape into existing Prometheus-based alerting with no extra exporter process.
- Developer notes:
  - `pkg/trend/trend.go`: `Record` (one run's flattened metrics, common to both TCP and UDP so a job's history stays comparable), `Store` interface, and `CSVStore`, an append-only CSV file (`encoding/csv`, no new dependency, no CGO) that writes a header on first use and skips a malformed row on read rather than failing the whole query. `FromResult` builds a `Record` from a `common.TestResult`, recording a failed run's error message instead of dropping it, and fills the upload packet buckets `PacketsLost`, `PacketsReordered` and `PayloadCorrupted` plus `HasDownload` and the `Down*` metrics (`DownMeanThroughput`, `DownMinThroughput`, `DownMaxThroughput`, `DownPacketLoss`, `DownPacketsLost`, `DownPacketsReordered`, `DownPayloadCorrupted`, `DownMeanJitter`, `DownMeanLatency`) from the nested download leg when the run measured one. The CSV therefore has 26 columns: `timestamp`, `job_id`, `test_type`, `test_size`, `server_addr`, `mean_throughput_mbps`, `min_throughput_mbps`, `max_throughput_mbps`, `packet_loss_percent`, `packets_lost`, `packets_reordered`, `payload_corrupted_packets`, `mean_jitter_ms`, `mean_latency_ms`, `success`, `error`, `has_download`, `down_mean_throughput_mbps`, `down_min_throughput_mbps`, `down_max_throughput_mbps`, `down_packet_loss_percent`, `down_packets_lost`, `down_packets_reordered`, `down_payload_corrupted_packets`, `down_mean_jitter_ms`, `down_mean_latency_ms`. Unsupported row widths are skipped without assigning their values to the supported schema.

  - `pkg/api/schedule.go`: `scheduledJobConfig` (the persisted, restartable definition — test type, server/ports, size/duration/etc., interval, optional `max_runs`) and `scheduledJob` (its runtime counters: run count, last run, last error). Each job runs on its own goroutine (`runScheduledJob`), immediately on creation and then every `interval_seconds`, calling `a.RunTCPTest`/`a.RunUDPTest` and appending the outcome — success or failure — to the trend store. A scheduled run calls the same `tryAcquireTestSlot` as every `/api/test/*` handler, so it never runs alongside a foreground test and corrupts either measurement by sharing the NIC and CPU; when the slot is busy it is skipped and retried on the next tick.
  - Job definitions (not their trend history, which already lives in the CSV) are persisted as JSON to `<store path>.jobs.json` on every create/delete and reloaded — and every job restarted under its original ID, so its history stays attached to it — the next time `SetTrendStore` runs, i.e. on process restart. This is what makes jobs survive a restart.
  - Endpoints (registered on the same authenticated mux as every other `/api/*` route, so any valid API key can manage schedules): `POST /api/schedule/create`, `GET /api/schedule/list`, `POST /api/schedule/delete`, `GET /api/schedule/results?id=&limit=` (JSON trend records, newest-last), and `GET /api/schedule/metrics` (Prometheus text exposition format: `netsplain_scheduled_run_count` and, per job, the latest `mean/min/max_throughput_mbps`, `packet_loss_percent`, `mean_jitter_ms`, `mean_latency_ms` and `success` gauges) — this built-in endpoint exports Prometheus metrics. The six value gauges carry a `direction` label: `direction="upload"` is always emitted from the run's top-level figures and `direction="download"` is added from the `Down*` fields when the latest record has `has_download` (for example `netsplain_scheduled_mean_throughput_mbps{job_id="X",test_type="tcp",direction="download"} 940.1`); `run_count` and `success` stay unlabelled. `/api/schedule/create` accepts `one_way` (default false) like the `/api/test/*` endpoints, and a bidirectional job's run budget is `2*duration+40 s`.
  - Flag: `--store <path>` (pkg/config/config.go) enables the feature; scheduling is otherwise a 400 ("scheduled testing is disabled: no trend store configured"). CSV storage has no database dependency and remains inspectable and portable to other tools.
  - Verification: `pkg/trend/trend_test.go` (append/query round trip, per-job filtering, `limit`, missing file, malformed row skipped) and `pkg/api/schedule_test.go` (auth required, disabled without a store, invalid configs rejected, a job actually runs against a live local `server.Server` and its result becomes queryable, delete stops it, and a second `API` instance pointed at the same store and jobs file resumes the job under its original ID).

### ML-based Anomaly Detection & Alerts
- Purpose: Learn each scheduled job's normal range for throughput, loss, jitter and latency from its own trend history, and alert when a new run deviates from it, without a human watching a dashboard.
- Value: Early detection of network or application regressions between deploys, or as a target degrades over days/weeks; a single, generic detector that applies to every scheduled job with no per-metric configuration.
- Developer notes:
  - `pkg/anomaly/anomaly.go`: a lightweight statistical baseline (mean and standard deviation over a job's past successful runs, one baseline per metric) rather than a heavier model such as Holt-Winters — a scheduled job's interval is typically minutes, not the seasonal (daily/weekly) cadence Holt-Winters targets, and mean/stddev is enough to catch a real regression while staying simple to reason about and to test. `Detect(history, latest, thresholdStdDevs)` returns one `Finding` per metric whose Z-score (standard deviations from the mean) meets or exceeds the threshold, in either direction — an implausible improvement is flagged exactly like a regression, since both usually mean something changed. A metric with fewer than `MinBaselineSamples` (5) successful historical runs, or whose historical values are all identical (floating-point rounding can leave a stable metric with a standard deviation near 1e-16, so the guard must tolerate numerical error), is skipped rather than flagged.
  - `pkg/api/schedule.go`: after each scheduled run, `evaluateAnomaly` reads the job's history (read before, not after, appending the new record — the baseline must not learn from the value it is about to judge), runs `Detect`, records any findings on the job (`last_anomaly_at`/`last_findings` in `/api/schedule/list`), and delivers a `POST` of the findings as JSON to the job's webhook in the background, so a slow or unreachable webhook cannot delay the next scheduled run.
  - A job may set its own `alert_webhook`/`anomaly_threshold` to override the server-wide `--alert-webhook`/`--anomaly-threshold` defaults (e.g. to route one job to a different Slack channel, or make one noisier job's threshold looser); alerting itself is a single server-wide `--anomaly-alert` on/off switch, not per-job, so enabling it can never be silently forgotten for one job.
  - Flags: `--anomaly-alert` (default off), `--alert-webhook <url>` (default webhook), `--anomaly-threshold <std devs>` (default 3.0; validated at startup, like `--impair`, so a malformed value fails fast with a clear error instead of at alert time).
  - Verification: `pkg/anomaly/anomaly_test.go` (no finding within baseline, minimum-sample and zero-variance guards including the floating-point rounding case above, a regression and an implausible improvement both flagged, a failed run never scored, findings sorted for deterministic output, webhook delivery and its failure modes) and `pkg/api/schedule_test.go` (alerting skipped when disabled or no webhook resolves, no alert for a normal value, and an end-to-end test proving a job's own `alert_webhook` is used instead of the server default when both are set).

---

## Proposed Roadmap Features

### Orchestrator Plugins (Kubernetes/Terraform)
- Status: ROADMAP
- Purpose: On-demand ephemeral agents across clusters/regions; run tests and collect results.
- Value: Multi-region testing, cloud-to-edge benchmarking.
- Approach: Helm chart; Terraform modules; API-first endpoints (/k8s/deploy|run|collect).
- Acceptance: Deploy, run, collect, destroy lifecycle automated.

### eBPF/XDP Inline Metrics (Linux-first)
- Status: ROADMAP
- Purpose: Kernel-level insights (RTT, retransmits, queueing delay, drop reasons).
- Value: Deeper diagnostics than userspace alone.
- Approach: eBPF collectors; graceful fallback on non-Linux; merge metrics into JSON.
- Flag: --use-bpf true.
- Acceptance: Metrics present when supported; fallbacks verified elsewhere.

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
