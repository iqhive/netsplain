// Command netsplain runs network measurements from the command line.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/iqhive/netsplain/pkg/api"
	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/server"
)

func main() {
	cfg, err := config.NewConfig()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	if cfg.ServerMode() {
		printBanner()
		runServer(cfg)
		return
	}

	if cfg.Client() != "" {
		printBanner()
		runClient(cfg)
		return
	}

	printBanner()
	fmt.Println("Usage:")
	fmt.Println("  Server mode: netsplain --server [options]")
	fmt.Println("  Client mode: netsplain --client --target <server> [options]")
	fmt.Println("\nExamples:")
	fmt.Println("  Start server:  netsplain --server --server_port 5201")
	fmt.Println("  Start server with API:  netsplain --server --server_port 5201 --api_key=your_secret_key")
	fmt.Println("  Run TCP test:   netsplain --client --target 192.168.1.10 --tcp")
	fmt.Println("  Run UDP test:   netsplain --client --target 192.168.1.10 --udp")
	fmt.Println("  Run QUIC test:  netsplain --client --target 192.168.1.10 --quic")
	fmt.Println("  Run MTU test:   netsplain --client --target 192.168.1.10 --mtu_discovery")
	fmt.Println("\nFor more options, use --help")
}

func printBanner() {
	fmt.Println("┌───────────────────────────────────────────────────────────┐")
	fmt.Println("│                                                           │")
	fmt.Println("│               N E T S P L A I N                           │")
	fmt.Println("│                                                           │")
	fmt.Println("│           Network Performance Analysis Tool               │")
	fmt.Println("│                                                           │")
	fmt.Println("└───────────────────────────────────────────────────────────┘")
	fmt.Println()
}

func runServer(cfg *config.Config) {
	fmt.Printf("Starting NetSplain server on %s:%d/%d/%d\n", cfg.ServerAddress(), cfg.TCPPort(), cfg.UDPPort(), cfg.QUICPort())

	if cfg.UseTLS() {
		fmt.Println("TLS encryption enabled")
	}

	s := server.NewServer(cfg.ServerAddress(), cfg.TCPPort(), cfg.UDPPort(), cfg.QUICPort(), cfg.Verbose(), cfg.UseTLS(), cfg.TLSCertFile(), cfg.TLSKeyFile())
	if err := s.Start(); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}

	var apiServer *api.API
	switch {
	case cfg.APIKey() != "":
		fmt.Printf("Starting API server on %s\n", cfg.APIAddress())

		authManager, err := auth.NewAuthManager(cfg.APIKey(), cfg.APIAdminKey(), cfg.APIRateLimit(), cfg.APIAuditLog())
		if err != nil {
			log.Fatalf("Failed to create authentication manager: %v", err)
		}

		apiServer = api.NewAPI(authManager)
		go func() {
			if err := apiServer.StartHTTPServer(cfg.APIAddress()); err != nil {
				log.Printf("API server error: %v", err)
			}
		}()

	default:
		fmt.Println("API server not started: No API key configured. Set the 'api_key' parameter to enable the API server.")
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\nShutting down server...")
	if err := s.Stop(); err != nil {
		log.Printf("Error stopping server: %v", err)
	}
}

func runClient(cfg *config.Config) {
	if cfg.Client() == "" {
		fmt.Println("\nError: --client <server:port> is required to run in client mode.")
		fmt.Println("Usage:")
		fmt.Println("  netsplain --client <server:port> [options]")
		fmt.Println("For more options, use --help")
		os.Exit(1)
	}

	host, ipv4, ipv6, err := cfg.GetClientAddresses()
	if err != nil {
		log.Printf("GetClientAddresses: %v", err)
		fmt.Printf("Error: --client must be in the form <server:port> and a valid IP, got '%s'\n", cfg.Client())
		os.Exit(1)
	}

	switch {
	case ipv4.IsValid() && ipv6.IsValid():
		fmt.Printf("NetSplain client connecting to %s (ports %d/%d/%d), IPv4 (%s) and IPv6 (%s)\n", host, cfg.TCPPort(), cfg.UDPPort(), cfg.QUICPort(), ipv4.String(), ipv6.String())

	case ipv4.IsValid():
		fmt.Printf("NetSplain client connecting to %s (ports %d/%d/%d), IPv4 (%s)\n", host, cfg.TCPPort(), cfg.UDPPort(), cfg.QUICPort(), ipv4.String())

	case ipv6.IsValid():
		fmt.Printf("NetSplain client connecting to %s (ports %d/%d/%d), IPv6 (%s)\n", host, cfg.TCPPort(), cfg.UDPPort(), cfg.QUICPort(), ipv6.String())

	default:
		log.Fatalf("NetSplain client mode requires valid hostname or IP")
	}

	if cfg.UseTLS() {
		fmt.Println("TLS encryption enabled")
	}

	if cfg.UseIPv6() {
		fmt.Println("IPv6 support enabled - will test both IPv4 and IPv6 addresses when hostname is provided")
	}

	var summary common.TestSummary
	summary.ServerAddress = host
	summary.ServerTCPPort = cfg.TCPPort()
	summary.ServerUDPPort = cfg.UDPPort()
	summary.ServerQUICPort = cfg.QUICPort()
	summary.StartTime = time.Now()

	addresses := []struct {
		label string
		addr  string
	}{
		{"IPv4", ipv4.String()},
	}

	if ipv6.IsValid() && cfg.UseIPv6() {
		addresses = append(addresses, struct {
			label string
			addr  string
		}{"IPv6", ipv6.String()})
	}

	for _, a := range addresses {
		if a.addr == "<invalid>" || a.addr == "" {
			continue
		}
		fmt.Printf("\n--- Testing %s address: %s ---\n", a.label, a.addr)
		c := client.NewClient(a.addr, cfg.TCPPort(), cfg.UDPPort(), cfg.QUICPort(), cfg.Verbose(), cfg.UseTLS(), cfg.UseIPv6())

		if cfg.TCPTest() {
			fmt.Println("\nRunning TCP tests...")

			fmt.Println("- Small transfer size test")
			result, err := c.RunTCPTest(common.SmallTest, cfg.Parallel(), cfg.Duration(), cfg.TCPBufferSize())
			switch {
			case err != nil:
				log.Printf("Small TCP test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printTCPResult(result)
			}

			fmt.Println("- Medium transfer size test")
			result, err = c.RunTCPTest(common.MediumTest, cfg.Parallel(), cfg.Duration(), cfg.TCPBufferSize())
			switch {
			case err != nil:
				log.Printf("Medium TCP test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printTCPResult(result)
			}

			fmt.Println("- Large transfer size test")
			result, err = c.RunTCPTest(common.LargeTest, cfg.Parallel(), cfg.Duration(), cfg.TCPBufferSize())
			switch {
			case err != nil:
				log.Printf("Large TCP test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printTCPResult(result)
			}
		}

		if cfg.UDPTest() {
			fmt.Println("\nRunning UDP tests...")

			fmt.Println("- Small packet size test")
			result, err := c.RunUDPTest(common.SmallTest, cfg.Duration(), cfg.UDPBandwidth())
			switch {
			case err != nil:
				log.Printf("Small UDP test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printUDPResult(result)
			}

			fmt.Println("- Medium packet size test")
			result, err = c.RunUDPTest(common.MediumTest, cfg.Duration(), cfg.UDPBandwidth())
			switch {
			case err != nil:
				log.Printf("Medium UDP test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printUDPResult(result)
			}

			fmt.Println("- Large packet size test")
			result, err = c.RunUDPTest(common.LargeTest, cfg.Duration(), cfg.UDPBandwidth())
			switch {
			case err != nil:
				log.Printf("Large UDP test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printUDPResult(result)
			}
		}

		if cfg.QUICTest() {
			fmt.Println("\nRunning QUIC tests...")

			fmt.Println("- Small transfer size test")
			result, err := c.RunQUICTest(common.SmallTest, cfg.Duration())
			switch {
			case err != nil:
				log.Printf("Small QUIC test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printQUICResult(result)
			}

			fmt.Println("- Medium transfer size test")
			result, err = c.RunQUICTest(common.MediumTest, cfg.Duration())
			switch {
			case err != nil:
				log.Printf("Medium QUIC test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printQUICResult(result)
			}

			fmt.Println("- Large transfer size test")
			result, err = c.RunQUICTest(common.LargeTest, cfg.Duration())
			switch {
			case err != nil:
				log.Printf("Large QUIC test failed for %s: %v", a.label, err)

			default:
				summary.Results = append(summary.Results, *result)
				printQUICResult(result)
			}
		}

		if cfg.MTUDiscovery() {
			fmt.Println("\nRunning MTU discovery...")
			mtu, err := c.DiscoverMTU()
			switch {
			case err != nil:
				log.Printf("MTU discovery failed for %s: %v", a.label, err)

			default:
				result := common.TestResult{
					Type:      common.MTUTest,
					MTU:       mtu,
					StartTime: time.Now(),
					EndTime:   time.Now(),
				}
				summary.Results = append(summary.Results, result)
				fmt.Printf("Path MTU: %d bytes\n", mtu)
			}
		}
	}

	summary.EndTime = time.Now()

	if cfg.ExportResults() != "" {
		switch err := common.ExportResultsToFile(&summary, cfg.ExportResults()); {
		case err != nil:
			log.Printf("Failed to export results to %s: %v", cfg.ExportResults(), err)

		default:
			fmt.Printf("\nResults exported to %s\n", cfg.ExportResults())
		}
	}

	if cfg.JSONOutput() {
		jsonData, err := json.MarshalIndent(summary, "", "  ")
		switch {
		case err != nil:
			log.Printf("Failed to generate JSON output: %v", err)

		default:
			fmt.Println("\nJSON Results:")
			fmt.Println(string(jsonData))
		}
	}
}

func printTCPResult(result *common.TestResult) {
	fmt.Println("  ┌─────────────────────────────────────────────────────┐")
	fmt.Println("  │                   TCP TEST RESULTS                   │")
	fmt.Println("  ├───────────────────────────┬─────────────────────────┤")
	fmt.Printf("  │ Test Duration             │ %-23.2f s │\n", result.Duration)
	fmt.Printf("  │ Data Transferred          │ %-23s │\n", common.FormatBytes(result.BytesSent))
	fmt.Printf("  │ Average Throughput        │ %-23s │\n", common.FormatThroughput(result.MeanThroughput))

	if result.TimeToFirstByte > 0 {
		fmt.Printf("  │ Time to First Byte        │ %-23.2f ms │\n", result.TimeToFirstByte)
	}

	if result.Parallel > 1 {
		fmt.Printf("  │ Parallel Connections      │ %-23d │\n", result.Parallel)
		fmt.Printf("  │ Min Throughput            │ %-23s │\n", common.FormatThroughput(result.MinThroughput))
		fmt.Printf("  │ Median Throughput         │ %-23s │\n", common.FormatThroughput(result.MedianThroughput))
		fmt.Printf("  │ Max Throughput            │ %-23s │\n", common.FormatThroughput(result.MaxThroughput))
	}

	fmt.Println("  └───────────────────────────┴─────────────────────────┘")
}

func printUDPResult(result *common.TestResult) {
	fmt.Println("  ┌─────────────────────────────────────────────────────┐")
	fmt.Println("  │                   UDP TEST RESULTS                   │")
	fmt.Println("  ├───────────────────────────┬─────────────────────────┤")
	fmt.Printf("  │ Test Duration             │ %-23.2f s │\n", result.Duration)
	fmt.Printf("  │ Data Transferred          │ %-23s │\n", common.FormatBytes(result.BytesSent))
	fmt.Printf("  │ Average Throughput        │ %-23s │\n", common.FormatThroughput(result.MeanThroughput))
	fmt.Printf("  │ Packets Sent              │ %-23d │\n", result.PacketsSent)
	fmt.Printf("  │ Packets Received          │ %-23d │\n", result.PacketsReceived)

	if result.PacketLoss > 0 {
		fmt.Printf("  │ Packet Loss               │ %-23.2f%% │\n", result.PacketLoss)
	}

	if result.Corrupted > 0 {
		fmt.Printf("  │ Corrupted Packets         │ %-23d │\n", result.Corrupted)
	}

	fmt.Println("  └───────────────────────────┴─────────────────────────┘")
}

func printQUICResult(result *common.TestResult) {
	fmt.Println("  ┌─────────────────────────────────────────────────────┐")
	fmt.Println("  │                  QUIC TEST RESULTS                   │")
	fmt.Println("  ├───────────────────────────┬─────────────────────────┤")
	fmt.Printf("  │ Test Duration             │ %-23.2f s │\n", result.Duration)
	fmt.Printf("  │ Data Transferred          │ %-23s │\n", common.FormatBytes(result.BytesSent))
	fmt.Printf("  │ Average Throughput        │ %-23s │\n", common.FormatThroughput(result.MeanThroughput))

	if result.TimeToFirstByte > 0 {
		fmt.Printf("  │ Time to First Byte        │ %-23.2f ms │\n", result.TimeToFirstByte)
	}

	if result.MinLatency > 0 {
		fmt.Printf("  │ Min Latency               │ %-23.2f ms │\n", result.MinLatency)
		fmt.Printf("  │ Mean Latency              │ %-23.2f ms │\n", result.MeanLatency)
		fmt.Printf("  │ Median Latency            │ %-23.2f ms │\n", result.MedianLatency)
		fmt.Printf("  │ Max Latency               │ %-23.2f ms │\n", result.MaxLatency)
	}

	if result.MinJitter > 0 {
		fmt.Printf("  │ Min Jitter                │ %-23.2f ms │\n", result.MinJitter)
		fmt.Printf("  │ Mean Jitter               │ %-23.2f ms │\n", result.MeanJitter)
		fmt.Printf("  │ Median Jitter             │ %-23.2f ms │\n", result.MedianJitter)
		fmt.Printf("  │ Max Jitter                │ %-23.2f ms │\n", result.MaxJitter)
		fmt.Printf("  │ 95th Percentile Jitter    │ %-23.2f ms │\n", result.JitterP95)
		fmt.Printf("  │ 99th Percentile Jitter    │ %-23.2f ms │\n", result.JitterP99)
	}

	fmt.Println("  └───────────────────────────┴─────────────────────────┘")
}
