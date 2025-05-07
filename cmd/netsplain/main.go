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

	if cfg.ServerMode {
		printBanner()
		runServer(cfg)
		return
	}

	if cfg.ClientMode {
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
	fmt.Println("  Run TCP test:  netsplain --client --target 192.168.1.10 --tcp")
	fmt.Println("  Run UDP test:  netsplain --client --target 192.168.1.10 --udp")
	fmt.Println("  Run MTU test:  netsplain --client --target 192.168.1.10 --mtu_discovery")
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
	fmt.Printf("Starting NetSplain server on %s:%d\n", cfg.ServerAddress, cfg.ServerPort)

	if cfg.UseTLS {
		fmt.Println("TLS encryption enabled")
	}

	s := server.NewServer(cfg.ServerAddress, cfg.ServerPort, cfg.Verbose, cfg.UseTLS, cfg.TLSCertFile, cfg.TLSKeyFile)
	if err := s.Start(); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	fmt.Println("\nShutting down server...")
	s.Stop()
}

func runClient(cfg *config.Config) {
	fmt.Printf("NetSplain client connecting to %s:%d\n", cfg.ClientTarget, cfg.ClientPort)

	if cfg.UseTLS {
		fmt.Println("TLS encryption enabled")
	}

	if cfg.UseIPv6 {
		fmt.Println("IPv6 support enabled - will test both IPv4 and IPv6 addresses when hostname is provided")
	}

	c := client.NewClient(cfg.ClientTarget, cfg.ClientPort, cfg.Verbose, cfg.UseTLS, cfg.UseIPv6)

	summary := common.TestSummary{
		ServerAddress: cfg.ClientTarget,
		ServerPort:    cfg.ClientPort,
		StartTime:     time.Now(),
	}

	if cfg.TCPTest {
		fmt.Println("\nRunning TCP tests...")

		fmt.Println("- Small transfer size test")
		result, err := c.RunTCPTest(common.SmallTest, cfg.Parallel, cfg.Duration, cfg.TCPBufferSize)
		switch {
		case err != nil:
			log.Printf("Small TCP test failed: %v", err)

		default:
			summary.Results = append(summary.Results, *result)
			printTCPResult(result)
		}

		fmt.Println("- Medium transfer size test")
		result, err = c.RunTCPTest(common.MediumTest, cfg.Parallel, cfg.Duration, cfg.TCPBufferSize)
		switch {
		case err != nil:
			log.Printf("Medium TCP test failed: %v", err)

		default:
			summary.Results = append(summary.Results, *result)
			printTCPResult(result)
		}

		fmt.Println("- Large transfer size test")
		result, err = c.RunTCPTest(common.LargeTest, cfg.Parallel, cfg.Duration, cfg.TCPBufferSize)
		switch {
		case err != nil:
			log.Printf("Large TCP test failed: %v", err)

		default:
			summary.Results = append(summary.Results, *result)
			printTCPResult(result)
		}
	}

	if cfg.UDPTest {
		fmt.Println("\nRunning UDP tests...")

		fmt.Println("- Small packet size test")
		result, err := c.RunUDPTest(common.SmallTest, cfg.Duration, cfg.UDPBandwidth)
		switch {
		case err != nil:
			log.Printf("Small UDP test failed: %v", err)

		default:
			summary.Results = append(summary.Results, *result)
			printUDPResult(result)
		}

		fmt.Println("- Medium packet size test")
		result, err = c.RunUDPTest(common.MediumTest, cfg.Duration, cfg.UDPBandwidth)
		switch {
		case err != nil:
			log.Printf("Medium UDP test failed: %v", err)

		default:
			summary.Results = append(summary.Results, *result)
			printUDPResult(result)
		}

		fmt.Println("- Large packet size test")
		result, err = c.RunUDPTest(common.LargeTest, cfg.Duration, cfg.UDPBandwidth)
		switch {
		case err != nil:
			log.Printf("Large UDP test failed: %v", err)

		default:
			summary.Results = append(summary.Results, *result)
			printUDPResult(result)
		}
	}

	if cfg.MTUDiscovery {
		fmt.Println("\nRunning MTU discovery...")
		mtu, err := c.DiscoverMTU()
		switch {
		case err != nil:
			log.Printf("MTU discovery failed: %v", err)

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

	summary.EndTime = time.Now()

	if cfg.JSONOutput {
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
