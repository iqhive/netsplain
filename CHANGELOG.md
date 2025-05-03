# Changelog

## Unreleased

### Fixed

- A TCP upload could finish with too few bytes in the server’s result. The
  server now drains the connection before reporting how many bytes it received.
