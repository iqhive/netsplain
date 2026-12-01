# Changelog

## Unreleased

See the [feature guide](FEATURES.md) for the full list of measurements.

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
