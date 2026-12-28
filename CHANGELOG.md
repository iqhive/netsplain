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
- A second Ctrl-C stops the running test, and SIGTERM stops it straight away.
  Until now SIGTERM let the test finish, and every signal after the first was
  ignored. After the first Ctrl-C the remaining sizes of `--all-test-sizes`
  are no longer run either. The results so far are still printed and exported,
  and the exit status is 130.
- A run whose `--json` or `--export-results` output cannot be written exits
  with status 1, and so does `--analyze-pcap`.
- A server started with `--api-key` exits with an error when it cannot listen
  on `--api-address`. It used to run on without the API.
- The terminal UI's remote mode asks which server the API host is to test. It
  used to test `localhost`, the API host itself, unless `--client` was given.
  It now also passes on `--one-way` and the port typed with the server.
- `--impair` accepts a delay and a jitter of up to 10 seconds each.
  `--anomaly-threshold` must be a finite number, because `NaN` or `inf`
  turned alerting off without saying so.
- An automatic capture ring keeps at most 4,096 segments. A server with little
  traffic collected small ones for months, until the index was too large to
  read back and its pins were lost.
- A server captures on every interface its clients can come in by, up to 16.
  It used to capture on one only, so clients on a VPN, a VLAN, a second network
  card, in a container or on the server's own host could be missing. It looks
  for new interfaces every 10 seconds, and writes Ethernet captures also for
  tunnels.
- The index of a capture ring is written once a minute while only its newest
  segment grows, and otherwise when a segment or a pin changes. It used to be
  written every 2 seconds, which takes 40 GB a day for 4,096 segments.

### Security

- A client that reads its TCP download slowly has to give up its place on the
  server 15 seconds after the end of the test. One that took a few bytes at a
  time could keep a download slot for days, and enough of them shut everyone
  else out.
- The server never sends a UDP address more than 1.5 times the bytes it has
  received from it. A small control packet used to be answered with a result
  of up to three times its size, as often as it was repeated, and a forged
  source address could aim that at another host.
- The TCP load of a bufferbloat downlink takes one of the server's download
  slots, ends when the client stops reading, and stops with the server. It
  used to bypass the limits, so one host could fill the server's uplink for
  up to an hour.
- Analysing a capture takes memory for the test datagrams it holds. It used to
  take memory for the range of their sequence numbers, so a few thousand
  forged datagrams could use gigabytes.
- A client can no longer push the segments that hold other clients' loss out of
  a server's capture ring by calling its own connections investigation trials.
  A trial pins 15 seconds at most, and while trials hold more than half of
  `--pcap-pinned-mb` they go first. The client with the most pinned segments
  loses its oldest, so one that has loss for hours keeps no other's out.
- An MP-QUIC server keeps counting its clients' packets when datagrams from
  many made-up sources arrive. With 4,096 sources counted, new clients went
  uncounted and their per-path loss was missing.

### Fixed

- A TCP upload could finish with too few bytes in the server’s result. The
  server now drains the connection before reporting how many bytes it received.
- The QoS size test now checks whether the complete control reply fits in a
  single datagram, including counters for remarked and unclassified packets.
- When the REST server shuts down, it gives requests already in progress time
  to finish.
- If a capture shows a retransmission arriving before the original TCP
  segment, the loss report can now recognize those bytes as reordered.
- UDP loss counts the packets missing before the first one that arrived. A
  test that lost its first packets showed 0% loss.
- A TCP upload runs for its whole duration, however long connecting took. On a
  slow path a short test could report 0 Mbps as a valid result.
- UDP tests with `--mode auto` sample the throughput until the end of the test.
  Sampling used to stop at the plateau, so the minimum, median and maximum
  covered less time than the mean.
- When none of its UDP load arrives at the server, the bufferbloat test reports
  0 Mbps. It used to report the load it had sent.
- With parallel TCP streams, one that connected late counts for the time it ran.
  The total could come out higher than the link carries.
- A client's capture opens the interface that leads to the server. Tests over a
  VPN, a second network card or to this host's own addresses were often missing
  from it. The captures behind the MSS clamp and TCP Fast Open investigations
  do the same, also on hosts that keep their address on loopback.
- On Windows, which accepts a DSCP value and leaves the packets unmarked, the
  DSCP results say `not marked`. They used to say that the path had remarked
  the packets.
- The TCP Fast Open investigation no longer advises turning Fast Open off when
  the server has started to grant cookies again. It no longer reports the
  trials it runs without a cookie as altered by the path, and the counts in
  its race timing finding match the time that finding names.
- `--use-bpf` reports dropped packets on kernels where the queueing delay
  cannot be measured.
- A port in `--client` applies to the UDP tests also when `--tcp-port` names
  the same port.
- The duration in the summary is the time the tests took. For a server with
  two addresses it used to include the capture analysis in between.
- The terminal UI runs the DNS test once for a server with two addresses, and
  no longer shows it as a result of each.
- `--analyze-pcap` reads IPv4 segments over 64 KB (BIG TCP) at their full
  length and pcap files that hold frame check sequences. Above 200,000
  connections it no longer adds a new connection's packets to an earlier one
  on the same ports.
- `--analyze-pcap` reads a pcapng file with several interfaces in the order of
  time. Wireshark writes such files as each interface hands packets over, and a
  connection that leaves by one and returns by another was reported with
  retransmissions, or with a full receive window, that it did not have.
- A server's capture ring no longer keeps segments of an IPv6 test because the
  host dropped unrelated IPv4 packets.
- A capture on a full disk counts the packets that are in the file. It also
  counted those it could not write. On Windows a packet written in part could
  make the rest of the file unreadable.
- A capture that cannot write its packets, because the disk is full for
  example, logs a warning when it begins to lose them and later how many it
  lost. It used to lose them without a warning.
- A capture ring on a volume with less room than `--pcap-ring-mb` deletes old
  segments to go on, also on ZFS, which can take seconds to show the room of a
  deleted file. It used to stop recording for good once the volume was full,
  and a server could not start its capture there again.
- A capture on a network drive (NFS or SMB) waits for the server with each
  write. The system used to take writes that the server had no room for, which
  left a hole in the file where the capture had counted packets.
- A capture on a slow drive also has the last packets of a test. When a write
  held it up at the end, they used to be missing from the file and from the
  analysis.
- A capture ring stays within `--pcap-ring-mb` while a segment fills up. It
  used to go over by the size of that segment.
- A capture pins the right segments after the host's clock has been set.
- In a container, a server that starts again counts what a crashed one left
  behind into `--pcap-ring-mb`. Its process has the same number at every start,
  so the old segments looked like those of a running server for 3 hours, and
  every crash in that time left another full ring on disk.
- When a capture segment cannot be deleted, because another program on Windows
  has it open for example, the ring deletes the next oldest in its place and
  tries again later. It used to forget the segment and could outgrow
  `--pcap-ring-mb`.
- When a capture's index cannot be written, because another program on Windows
  is reading it for example, the ring tries again 2 seconds later. On a full
  disk it makes room for the index, once a minute at most. The old index used
  to stay for up to half an hour, and a server that crashed in that time lost
  its newest pins.
- On FreeBSD the UDP and QUIC tests get socket buffers of megabytes. FreeBSD
  refused the size they asked for and left 42 KB to receive into, so a fast UDP
  test reported the packets this host dropped as loss, and no datagram over
  9 KB could be sent.
- The warning about a small UDP receive buffer names the setting to raise on
  macOS and FreeBSD. It gave a Linux command on every system, and half the
  real size on all but Linux, so a server on Windows warned without a reason.
- On FreeBSD the MP-QUIC test no longer advises giving several IPv4 addresses,
  which FreeBSD cannot use.
- On 64-bit FreeBSD the MTU test warns when this host's own limit on UDP
  datagrams (`net.inet.udp.maxdgram`) ended the search. It used to report that
  size without the warning.

### Packaging

- Linux, Windows and macOS archives include the project licence, `NOTICE` and
  third-party notices for the Go modules linked into the binary. CI checks
  those notices against the module list in each archived binary.
