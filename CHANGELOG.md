# Changelog

## Unreleased

See the [feature guide](FEATURES.md) for the full list of measurements.

### Added

- `--use-bpf` collects kernel metrics of the tests' own flows on Linux with
  eBPF: the TCP smoothed RTT distribution, retransmissions, queueing delay,
  dropped packets with the kernel's reason. It needs root or capabilities and
  is off by default. `--use-xdp` adds a count of the server's packets at XDP.
  It is a separate flag because the XDP counter turns GRO off on the interface
  while it runs, which can lower the download rate. Queueing
  delay, drops and the XDP count are reported as unavailable when this host
  translates the server's address, because they cannot follow its packets.
- macOS and FreeBSD report the kernel's TCP statistics for each stream, in the
  same JSON fields and units as Linux and Windows. Neither counts timeouts,
  and FreeBSD counts no bytes; `no_rto_counts` and `no_byte_counts` mark
  what is unknown. The retransmission total is estimated from bytes on macOS,
  and on FreeBSD it is a lower bound when segmentation offload is on.

### Changed

- TCP tests report upload and download throughput separately. If a busy server
  refuses the download, the upload result is still available and
  `download_error` explains the refusal.

### Fixed

- A TCP upload could finish with too few bytes in the server’s result. The
  server now drains the connection before reporting how many bytes it received.
- The QoS size test now checks whether the complete control reply fits in a
  single datagram, including counters for remarked and unclassified packets.
- When the REST server shuts down, it gives requests already in progress time
  to finish.
- If a capture shows a retransmission arriving before the original TCP
  segment, the loss report can now recognize those bytes as reordered.

### Packaging

- Linux, Windows and macOS archives include the project licence, `NOTICE` and
  third-party notices for the Go modules linked into the binary. CI checks
  those notices against the module list in each archived binary.
