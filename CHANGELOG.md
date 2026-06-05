# Changelog

## Unreleased

### Changed

- TCP tests report upload and download throughput separately. If a busy server
  refuses the download, the upload result is still available and
  `download_error` explains the refusal.

### Fixed

- A TCP upload could finish with too few bytes in the server’s result. The
  server now drains the connection before reporting how many bytes it received.
