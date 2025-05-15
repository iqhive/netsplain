package config

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

// load applies built-in defaults, then netsplain.json, then command-line overrides.
func (cfg *Config) load(args []string) error {
	values := Config{
		ServerAddress: "0.0.0.0",
		ServerPort:    5201,
		Duration:      10,
		Parallel:      1,
		TCPTest:       true,
		TCPBufferSize: 128,
		UDPPacketSize: 1470,
		UDPBandwidth:  1000,
		UseIPv6:       true,
	}
	data, err := os.ReadFile("netsplain.json")
	if err == nil {
		if err := json.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("netsplain.json: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	flags := flag.NewFlagSet("netsplain", flag.ContinueOnError)
	flags.BoolVar(&values.ServerMode, "server", values.ServerMode, "Run in server mode")
	flags.StringVar(&values.ServerAddress, "server_address", values.ServerAddress, "Server address to bind to")
	flags.IntVar(&values.ServerPort, "server_port", values.ServerPort, "Server port to listen on")
	flags.StringVar(&values.Client, "client", values.Client, "Run in client mode and connect to specified server address and port (e.g. --client 192.168.1.10:5201)")
	flags.IntVar(&values.Duration, "duration", values.Duration, "Test duration in seconds")
	flags.IntVar(&values.Parallel, "parallel", values.Parallel, "Number of parallel connections")
	flags.BoolVar(&values.TCPTest, "tcp", values.TCPTest, "Run TCP tests")
	flags.IntVar(&values.TCPBufferSize, "tcp_buffer", values.TCPBufferSize, "TCP buffer size in KB")
	flags.BoolVar(&values.UDPTest, "udp", values.UDPTest, "Run UDP tests")
	flags.IntVar(&values.UDPPacketSize, "udp_packet", values.UDPPacketSize, "UDP packet size in bytes")
	flags.IntVar(&values.UDPBandwidth, "udp_bandwidth", values.UDPBandwidth, "UDP target bandwidth in Mbps")
	flags.BoolVar(&values.QUICTest, "quic", values.QUICTest, "Run QUIC protocol tests")
	flags.StringVar(&values.ExportResults, "export_results", values.ExportResults, "Export results to the specified JSON file")
	flags.BoolVar(&values.MTUDiscovery, "mtu_discovery", values.MTUDiscovery, "Run MTU discovery")
	flags.BoolVar(&values.UseTLS, "use_tls", values.UseTLS, "Use TLS for encrypted tests")
	flags.StringVar(&values.TLSCertFile, "tls_cert", values.TLSCertFile, "Path to TLS certificate file")
	flags.StringVar(&values.TLSKeyFile, "tls_key", values.TLSKeyFile, "Path to TLS key file")
	flags.BoolVar(&values.UseIPv6, "use_ipv6", values.UseIPv6, "Test IPv6 addresses when hostname is provided")
	flags.BoolVar(&values.JSONOutput, "json", values.JSONOutput, "Output results in JSON format")
	flags.BoolVar(&values.Verbose, "verbose", values.Verbose, "Verbose output")

	if err := flags.Parse(args); err != nil {
		return err
	}
	*cfg = values
	return nil
}
