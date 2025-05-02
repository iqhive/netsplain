# NetSplain

NetSplain is a command line network performance analyse / benchmarking tool.

It measures TCP and UDP throughput between two hosts. TCP runs can use several
parallel connections. UDP results include the packet count and loss.

Build and test with Go 1.23.6:

```sh
go build -o netsplain ./cmd/netsplain
go test ./...
```

Start the listener with `./netsplain --server --server_port 5201`. From a
second terminal, try `./netsplain --client --target 127.0.0.1 --duration 1`.
For UDP, add `--tcp=false --udp --udp_bandwidth 1`. Add `--json` to print
the result as JSON. Defaults can be set in `netsplain.json`, for example
`{"parallel": 2, "duration": 5}`. Command-line flags override the file.
