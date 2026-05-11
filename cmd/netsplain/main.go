// Command netsplain runs network measurements from the command line.
package main

import (
	"encoding/json"
	"fmt"
	"github.com/iqhive/netsplain/pkg/pcap"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/api"
	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/server"
	"github.com/iqhive/netsplain/pkg/ui"
)

func main() {
	cfg, err := config.NewConfig()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	if cfg.AnalyzePCAP() != "" {
		os.Exit(runAnalyzePCAP(cfg))
	}

	if cfg.CLIUI() {
		printBanner()
		if err := ui.RunInteractiveUI(cfg); err != nil {
			log.Fatalf("Failed to run interactive UI: %v", err)
		}
		return
	}

	if cfg.ServerMode() {
		printBanner()
		runServer(cfg)
		return
	}

	if cfg.Client() != "" || cfg.DNSTest() || cfg.HTTPTest() {
		printBanner()
		runClient(cfg)
		return
	}

	printBanner()
	fmt.Println("Usage:")
	fmt.Println("  Server mode: netsplain --server [options]")
	fmt.Println("  Client mode: netsplain --client <server> [options]")
	fmt.Println("\nExamples:")
	fmt.Println("  Start server:  netsplain --server --server_port 5201")
	fmt.Println("  Start server with API:  netsplain --server --server_port 5201 --api_key=your_secret_key")
	fmt.Println("  Run TCP test:   netsplain --client 192.168.1.10 --tcp")
	fmt.Println("  Run UDP test:   netsplain --client 192.168.1.10 --udp")
	fmt.Println("  Run QUIC test:  netsplain --client 192.168.1.10 --quic")
	fmt.Println("  Run MTU test:   netsplain --client 192.168.1.10 --mtu_discovery")
	fmt.Println("  Run DNS test:   netsplain --client 192.168.1.10 --dns --dns_server_ip 8.8.8.8 --dns_queries 20")
	fmt.Println("  Run HTTP test:  netsplain --client --http --http_method GET --http_url https://httpbin.org/get")
	fmt.Println("  Run QoS test:   netsplain --client 192.168.1.10 --qos --qos_mode full")
	fmt.Println("  Run QoS DSCP:   netsplain --client 192.168.1.10 --qos --qos_mode specific --qos_dscp 46")
	fmt.Println("  Enhanced mode:  netsplain --client 192.168.1.10 --enhanced_display")
	fmt.Println("  PCAP capture:   netsplain --client 192.168.1.10 --pcap /tmp/capture.pcap")
	fmt.Println("  Custom filter:  netsplain --client 192.168.1.10 --pcap /tmp/capture.pcap --pcap_filter \"tcp port 5201\"")
	fmt.Println("\nFor more options, use --help")
}

func printBanner() {
	fmt.Println("┌───────────────────────────────────────────────────────────┐")
	fmt.Println("│                                                           │")
	fmt.Println("│                     N E T S P L A I N                     │")
	fmt.Println("│                                                           │")
	fmt.Println("│             Network Performance Analysis Tool             │")
	fmt.Println("│                                                           │")
	fmt.Println("└───────────────────────────────────────────────────────────┘")
	fmt.Println()
}

func runServer(cfg *config.Config) {
	fmt.Printf("Starting NetSplain server on %s:%d (TCP), %s:%d (TLS), %s:%d (UDP), %s:%d (QUIC)\n",
		cfg.ServerAddress(), cfg.TCPPort(), cfg.ServerAddress(), cfg.TLSPort(), cfg.ServerAddress(), cfg.UDPPort(), cfg.ServerAddress(), cfg.QUICPort())

	if cfg.UseTLS() {
		fmt.Println("TLS encryption enabled")
	}

	s := server.NewServer(cfg.ServerAddress(), cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort(), cfg.Verbose(), cfg.UseTLS(), cfg.TLSCertFile(), cfg.TLSKeyFile())
	if err := s.Start(); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}

	{
		enabledTests := []common.TestType{common.TCPTest, common.UDPTest, common.QUICTest}
		var err error
		var target string
		switch {
		case cfg.PCAPExport() != "":
			target = cfg.PCAPExport()
			err = s.StartPCAPCapture(target, enabledTests)
		case cfg.PCAPAuto():
			rot := pcap.DefaultServerRotation()
			target = rot.Prefix + "*.pcap"
			err = s.StartPCAPRing(rot, enabledTests)
		}
		if err != nil {
			log.Printf("Failed to start server PCAP capture: %v", err)
		} else if target != "" && cfg.Verbose() {
			fmt.Printf("Started server PCAP capture to %s\n", target)
		}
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

	if s.IsPCAPActive() {
		switch err := s.StopPCAPCapture(); {
		case err != nil:
			log.Printf("Failed to stop server PCAP capture: %v", err)

		case cfg.Verbose():
			fmt.Printf("Stopped server PCAP capture\n")
		}
	}

	if err := s.Stop(); err != nil {
		log.Printf("Error stopping server: %v", err)
	}
}

func testEnabled(tests []common.TestType, test common.TestType) bool {
	for _, t := range tests {
		if t == test {
			return true
		}
	}
	return false
}

func runClient(cfg *config.Config) {
	if cfg.Client() == "" && !cfg.DNSTest() && !cfg.HTTPTest() {
		fmt.Println("\nError: --client <server:port> is required to run in client mode.")
		fmt.Println("Usage:")
		fmt.Println("  netsplain --client <server:port> [options]")
		fmt.Println("For more options, use --help")
		os.Exit(1)
	}

	var host string
	var ipv4, ipv6 netip.Addr
	var err error

	if cfg.Client() != "" {
		host, ipv4, ipv6, err = cfg.GetClientAddresses()
		if err != nil {
			iqlog.Error("GetClientAddresses: %v", err)
			fmt.Printf("Error: --client must be in the form <server:port> and a valid IP, got '%s'\n", cfg.Client())
			os.Exit(1)
		}
	}

	if cfg.Client() != "" {
		switch {
		case ipv4.IsValid() && ipv6.IsValid():
			fmt.Printf("NetSplain client connecting to %s (ports %d/%d/%d/%d), IPv4 (%s) and IPv6 (%s)\n", host, cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort(), ipv4.String(), ipv6.String())

		case ipv4.IsValid():
			fmt.Printf("NetSplain client connecting to %s (ports %d/%d/%d/%d), IPv4 (%s)\n", host, cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort(), ipv4.String())

		case ipv6.IsValid():
			fmt.Printf("NetSplain client connecting to %s (ports %d/%d/%d/%d), IPv6 (%s)\n", host, cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort(), ipv6.String())

		default:
			iqlog.Fatal("NetSplain client mode requires valid hostname or IP")
		}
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
	summary.ServerTLSPort = cfg.TLSPort()
	summary.ServerUDPPort = cfg.UDPPort()
	summary.ServerQUICPort = cfg.QUICPort()
	summary.StartTime = time.Now()

	var enabledTests []common.TestType
	if cfg.TCPTest() {
		enabledTests = append(enabledTests, common.TCPTest)
	}
	if cfg.TCPFastOpenTest() {
		enabledTests = append(enabledTests, common.TCPFastOpenTest)
	}
	if cfg.TLSFastOpenTest() {
		enabledTests = append(enabledTests, common.TLSFastOpenTest)
	}
	mtuHint := cfg.MTUHint()
	switch {
	case cfg.MTUDiscovery() && cfg.MTU() == 0:
		enabledTests = append(enabledTests, common.MTUTest)

	case cfg.MTU() > 0:
		mtuHint = cfg.MTU()
	}
	if cfg.UDPTest() {
		enabledTests = append(enabledTests, common.UDPTest)
	}
	if cfg.QUICTest() {
		enabledTests = append(enabledTests, common.QUICTest)
	}
	if cfg.HTTPTest() {
		enabledTests = append(enabledTests, common.HTTPTest)
	}
	if cfg.BufferbloatTest() {
		enabledTests = append(enabledTests, common.BufferbloatTest)
	}
	if cfg.DNSTest() {
		enabledTests = append(enabledTests, common.DNSTest)
	}
	if cfg.QoSTest() {
		enabledTests = append(enabledTests, common.QoSTest)
	}
	if len(enabledTests) == 0 && cfg.AllTests() {
		if cfg.MTU() == 0 {
			enabledTests = append(enabledTests, common.MTUTest)
		}
		enabledTests = append(enabledTests, common.QoSTest)
		enabledTests = append(enabledTests, common.DNSTest)
		enabledTests = append(enabledTests, common.TCPFastOpenTest)
		enabledTests = append(enabledTests, common.TLSFastOpenTest)
		enabledTests = append(enabledTests, common.UDPTest)
		enabledTests = append(enabledTests, common.QUICTest)
		enabledTests = append(enabledTests, common.HTTPTest)
		enabledTests = append(enabledTests, common.BufferbloatTest)
	}

	switch {
	case cfg.Client() == "" && (testEnabled(enabledTests, common.DNSTest) || testEnabled(enabledTests, common.HTTPTest)):
		fmt.Println("Running standalone DNS/HTTP tests...")
		c := client.NewClient("", 0, 0, 0, 0, cfg.DNSServerPort(), cfg.DNSServerIP(), cfg.Verbose(), cfg.UseTLS(), cfg.UseIPv6(), cfg.TLSVerifyCert(), cfg.TLSSessionResume(), cfg)

		if testEnabled(enabledTests, common.DNSTest) {
			fmt.Println("\nRunning DNS tests...")
			result, err := c.RunDNSTest(common.DNSTestParams{
				Queries:    cfg.DNSQueries(),
				Serial:     cfg.DNSSerial(),
				Parallel:   cfg.DNSParallel(),
				RecordType: cfg.DNSRecordType(),
				RecordName: cfg.DNSRecordName(),
			})
			switch {
			case err != nil:
				log.Printf("DNS test failed: %v", err)

			default:
				summary.Results = append(summary.Results, *result)
				fmt.Printf("✓ DNS test completed\n")
			}
		}

		if testEnabled(enabledTests, common.HTTPTest) && cfg.HTTPURL() != "" {
			fmt.Println("\nRunning HTTP tests...")
			result, err := c.RunHTTPTest(common.HTTPTestParams{
				Method:      cfg.HTTPMethod(),
				URL:         cfg.HTTPURL(),
				Payload:     cfg.HTTPPayload(),
				PayloadFile: cfg.HTTPPayloadFile(),
				Queries:     cfg.HTTPQueries(),
				Serial:      cfg.HTTPSerial(),
				Parallel:    cfg.HTTPParallel(),
			})
			switch {
			case err != nil:
				log.Printf("HTTP test failed: %v", err)

			default:
				summary.Results = append(summary.Results, *result)
				fmt.Printf("✓ HTTP test completed\n")
			}
		}

	default:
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
			firstResultForAddr := len(summary.Results)
			c := client.NewClient(a.addr, cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort(), cfg.DNSServerPort(), cfg.DNSServerIP(), cfg.Verbose(), cfg.UseTLS(), cfg.UseIPv6(), cfg.TLSVerifyCert(), cfg.TLSSessionResume(), cfg)

			{
				pcapPath := cfg.PCAPExport()
				if pcapPath == "" && cfg.PCAPAuto() {
					base := fmt.Sprintf("netsplain_client_%s_%d.pcap", strings.ToLower(a.label), time.Now().Unix())
					pcapPath = fmt.Sprintf("%s/%s", os.TempDir(), base)
				}
				if pcapPath != "" {
					switch err := c.StartPCAPCapture(pcapPath, enabledTests); {
					case err != nil:
						log.Printf("Failed to start PCAP capture: %v", err)

					case cfg.Verbose():
						fmt.Printf("Started PCAP capture to %s\n", pcapPath)
					}
				}
			}

			fmt.Println("\n--- Starting parallel low-bandwidth tests ---")
			var wg sync.WaitGroup
			var resultsMutex sync.Mutex

			switch {
			case testEnabled(enabledTests, common.MTUTest):
				wg.Add(1)
				go func() {
					defer wg.Done()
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
						resultsMutex.Lock()
						summary.Results = append(summary.Results, result)
						resultsMutex.Unlock()
						fmt.Printf("✓ MTU discovery completed (MTU = %d)\n", mtu)
						if mtuHint == 0 {
							mtuHint = mtu
						}
					}
				}()

			default:
				if mtuHint > 0 {
					fmt.Printf("✓ Using MTU (MTU = %d)\n", mtuHint)
				}
			}

			if testEnabled(enabledTests, common.QoSTest) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					fmt.Println("\nRunning QoS/DSCP validation tests...")
					result, err := c.RunQoSTest(common.QoSTestParams{
						Mode:           cfg.QoSMode(),
						DSCP:           cfg.QoSDSCP(),
						Duration:       cfg.Duration(),
						Bandwidth:      cfg.QoSBandwidth(),
						NumDSCPPackets: cfg.QoSNumDscpPkts(),
					})
					switch {
					case err != nil:
						log.Printf("QoS test failed for %s: %v", a.label, err)

					default:
						resultsMutex.Lock()
						summary.Results = append(summary.Results, *result)
						resultsMutex.Unlock()
						fmt.Printf("✓ QoS test completed\n")
					}
				}()
			}

			if testEnabled(enabledTests, common.DNSTest) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					fmt.Println("\nRunning DNS tests...")
					result, err := c.RunDNSTest(common.DNSTestParams{
						Queries:    cfg.DNSQueries(),
						Serial:     cfg.DNSSerial(),
						Parallel:   cfg.DNSParallel(),
						RecordType: cfg.DNSRecordType(),
						RecordName: cfg.DNSRecordName(),
					})
					switch {
					case err != nil:
						log.Printf("DNS test failed for %s: %v", a.label, err)

					default:
						resultsMutex.Lock()
						summary.Results = append(summary.Results, *result)
						resultsMutex.Unlock()
						fmt.Printf("✓ DNS test completed\n")
					}
				}()
			}

			wg.Wait()
			fmt.Println("\n--- All initial (parallel) tests completed, starting bandwidth tests ---")
			if mtuHint == 0 {
				mtuHint = 1500
			}
			if cfg.SmallPayloadSize() == 0 {
				switch {
				case mtuHint > 1500:
					if err := cfg.Set("small_payload_size", 1460); err != nil {
						log.Printf("Failed to set small_payload_size: %v", err)
					}

				default:
					if err := cfg.Set("small_payload_size", mtuHint-40); err != nil {
						log.Printf("Failed to set small_payload_size: %v", err)
					}
				}
			}
			if cfg.MediumPayloadSize() == 0 {
				if err := cfg.Set("medium_payload_size", (64*1024)/(mtuHint-40)*(mtuHint-40)); err != nil {
					log.Printf("Failed to set medium_payload_size: %v", err)
				}
			}
			if cfg.LargePayloadSize() == 0 {
				if err := cfg.Set("large_payload_size", (1024*1024)/(mtuHint-40)*(mtuHint-40)); err != nil {
					log.Printf("Failed to set large_payload_size: %v", err)
				}
			}

			if testEnabled(enabledTests, common.TCPTest) {
				fmt.Println("\nRunning TCP tests...")

				if cfg.AllTestSizes() {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.SmallTest,
						PayloadSize: cfg.SmallPayloadSize(),
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						MTUHint:     mtuHint,
					}, common.PrintProgress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						log.Printf("Small TCP test failed for %s: %v", a.label, err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small TCP test completed\n")
					}

					result, err = c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.MediumTest,
						PayloadSize: cfg.MediumPayloadSize(),
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						MTUHint:     mtuHint,
					}, common.PrintProgress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						log.Printf("Medium TCP test failed for %s: %v", a.label, err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium TCP test completed\n")
					}
				}

				result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
					Size:        common.LargeTest,
					PayloadSize: cfg.LargePayloadSize(),
					Parallel:    cfg.Parallel(),
					Duration:    cfg.Duration(),
					BufferSize:  cfg.TCPBufferSize(),
					MTUHint:     mtuHint,
				}, common.PrintProgress, nil)
				common.ClearProgress()
				switch {
				case err != nil:
					log.Printf("Large TCP test failed for %s: %v", a.label, err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ Large TCP test completed\n")
				}
			}

			if testEnabled(enabledTests, common.TCPFastOpenTest) {
				fmt.Println("\nRunning TCP Fast Open tests...")

				if cfg.AllTestSizes() {
					result, err := c.RunTCPTest(common.TCPTestParams{
						Size:        common.SmallTest,
						PayloadSize: cfg.SmallPayloadSize(),
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						MTUHint:     mtuHint,
					})
					switch {
					case err != nil:
						log.Printf("Small TCP Fast Open test failed for %s: %v", a.label, err)

					default:
						result.Type = common.TCPFastOpenTest
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small TCP Fast Open test completed\n")
					}

					result, err = c.RunTCPTest(common.TCPTestParams{
						Size:        common.MediumTest,
						PayloadSize: cfg.MediumPayloadSize(),
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						MTUHint:     mtuHint,
					})
					switch {
					case err != nil:
						log.Printf("Medium TCP Fast Open test failed for %s: %v", a.label, err)

					default:
						result.Type = common.TCPFastOpenTest
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium TCP Fast Open test completed\n")
					}
				}

				result, err := c.RunTCPTest(common.TCPTestParams{
					Size:        common.LargeTest,
					PayloadSize: cfg.LargePayloadSize(),
					Parallel:    cfg.Parallel(),
					Duration:    cfg.Duration(),
					BufferSize:  cfg.TCPBufferSize(),
					UseFastOpen: true,
					MTUHint:     mtuHint,
				})
				switch {
				case err != nil:
					log.Printf("Large TCP Fast Open test failed for %s: %v", a.label, err)

				default:
					result.Type = common.TCPFastOpenTest
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ Large TCP Fast Open test completed\n")
				}
			}

			if testEnabled(enabledTests, common.TLSFastOpenTest) {
				fmt.Println("\nRunning TLS Fast Open tests...")

				if cfg.AllTestSizes() {
					result, err := c.RunTCPTest(common.TCPTestParams{
						Size:        common.SmallTest,
						PayloadSize: cfg.SmallPayloadSize(),
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						MTUHint:     mtuHint,
					})
					switch {
					case err != nil:
						log.Printf("Small TLS Fast Open test failed for %s: %v", a.label, err)

					default:
						result.Type = common.TLSFastOpenTest
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small TLS Fast Open test completed\n")
					}

					result, err = c.RunTCPTest(common.TCPTestParams{
						Size:        common.MediumTest,
						PayloadSize: cfg.MediumPayloadSize(),
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						MTUHint:     mtuHint,
					})
					switch {
					case err != nil:
						log.Printf("Medium TLS Fast Open test failed for %s: %v", a.label, err)

					default:
						result.Type = common.TLSFastOpenTest
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium TLS Fast Open test completed\n")
					}
				}

				result, err := c.RunTCPTest(common.TCPTestParams{
					Size:        common.LargeTest,
					PayloadSize: cfg.LargePayloadSize(),
					Parallel:    cfg.Parallel(),
					Duration:    cfg.Duration(),
					BufferSize:  cfg.TCPBufferSize(),
					UseFastOpen: true,
					MTUHint:     mtuHint,
				})
				switch {
				case err != nil:
					log.Printf("Large TLS Fast Open test failed for %s: %v", a.label, err)

				default:
					result.Type = common.TLSFastOpenTest
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ Large TLS Fast Open test completed\n")
				}
			}

			if testEnabled(enabledTests, common.UDPTest) {
				fmt.Println("\nRunning UDP tests...")

				if cfg.AllTestSizes() {
					result, err := c.RunUDPTestWithProgress(common.UDPTestParams{
						Size:        common.SmallTest,
						PayloadSize: cfg.SmallPayloadSize(),
						Duration:    cfg.Duration(),
						Bandwidth:   cfg.UDPBandwidth(),
					}, common.PrintProgress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						log.Printf("Small UDP test failed for %s: %v", a.label, err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small UDP test completed\n")
					}

					result, err = c.RunUDPTestWithProgress(common.UDPTestParams{
						Size:        common.MediumTest,
						PayloadSize: cfg.MediumPayloadSize(),
						Duration:    cfg.Duration(),
						Bandwidth:   cfg.UDPBandwidth(),
					}, common.PrintProgress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						log.Printf("Medium UDP test failed for %s: %v", a.label, err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium UDP test completed\n")
					}
				}

				result, err := c.RunUDPTestWithProgress(common.UDPTestParams{
					Size:        common.LargeTest,
					PayloadSize: cfg.LargePayloadSize(),
					Duration:    cfg.Duration(),
					Bandwidth:   cfg.UDPBandwidth(),
				}, common.PrintProgress, nil)
				common.ClearProgress()
				switch {
				case err != nil:
					log.Printf("Large UDP test failed for %s: %v", a.label, err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ Large UDP test completed\n")
				}
			}

			if testEnabled(enabledTests, common.QUICTest) {
				fmt.Println("\nRunning QUIC tests...")

				if cfg.AllTestSizes() {
					result, err := c.RunQUICTestWithProgress(common.QUICTestParams{
						Size:     common.SmallTest,
						Duration: cfg.Duration(),
					}, common.PrintProgress)
					common.ClearProgress()
					switch {
					case err != nil:
						log.Printf("Small QUIC test failed for %s: %v", a.label, err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small QUIC test completed\n")
					}

					result, err = c.RunQUICTestWithProgress(common.QUICTestParams{
						Size:     common.MediumTest,
						Duration: cfg.Duration(),
					}, common.PrintProgress)
					common.ClearProgress()
					switch {
					case err != nil:
						log.Printf("Medium QUIC test failed for %s: %v", a.label, err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium QUIC test completed\n")
					}
				}

				result, err := c.RunQUICTestWithProgress(common.QUICTestParams{
					Size:     common.LargeTest,
					Duration: cfg.Duration(),
				}, common.PrintProgress)
				common.ClearProgress()
				switch {
				case err != nil:
					log.Printf("Large QUIC test failed for %s: %v", a.label, err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ Large QUIC test completed\n")
				}
			}

			if testEnabled(enabledTests, common.HTTPTest) && cfg.HTTPURL() != "" {
				fmt.Println("\nRunning HTTP tests...")
				result, err := c.RunHTTPTest(common.HTTPTestParams{
					Method:      cfg.HTTPMethod(),
					URL:         cfg.HTTPURL(),
					Payload:     cfg.HTTPPayload(),
					PayloadFile: cfg.HTTPPayloadFile(),
					Queries:     cfg.HTTPQueries(),
					Serial:      cfg.HTTPSerial(),
					Parallel:    cfg.HTTPParallel(),
				})
				switch {
				case err != nil:
					log.Printf("HTTP test failed for %s: %v", a.label, err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ HTTP test completed\n")
				}
			}

			if testEnabled(enabledTests, common.BufferbloatTest) {
				fmt.Printf("\nRunning Bufferbloat test (Load:%s Test:%s) ...\n", cfg.BBProtoLoad(), cfg.BBProtoTest())
				result, err := c.RunBufferbloatTestWithProgress(common.BufferbloatTestParams{
					Duration:         cfg.BBDuration(),
					BaselineProbeHz:  cfg.BBProbeHz(),
					LoadBandwidth:    cfg.BBLoadBandwidth(),
					LoadPacketSize:   cfg.BBLoadPacketSize(),
					ProtoTest:        cfg.BBProtoTest(),
					ProtoLoad:        cfg.BBProtoLoad(),
					EnablePCAP:       cfg.BBPCAP(),
					Downlink:         cfg.BBDownlink(),
					MTU:              mtuHint,
					UseTLS:           cfg.UseTLS(),
					TLSCertFile:      cfg.TLSCertFile(),
					TLSKeyFile:       cfg.TLSKeyFile(),
					TLSVerifyCert:    cfg.TLSVerifyCert(),
					TLSSessionResume: cfg.TLSSessionResume(),
				}, common.PrintProgress)
				common.ClearProgress()
				switch {
				case err != nil:
					log.Printf("Bufferbloat test failed for %s: %v", a.label, err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ Bufferbloat test completed\n")
				}
			}

			if cfg.PCAPExport() != "" {
				switch err := c.StopPCAPCapture(); {
				case err != nil:
					log.Printf("Failed to stop PCAP capture: %v", err)

				case cfg.Verbose():
					fmt.Printf("Stopped PCAP capture\n")
				}
			}
			resultsMutex.Lock()
			for i := firstResultForAddr; i < len(summary.Results); i++ {
				summary.Results[i].Address = a.addr
			}
			resultsMutex.Unlock()
		}
	}

	summary.EndTime = time.Now()

	if len(summary.Results) > 0 {
		fmt.Println("\n" + strings.Repeat("=", 100))
		fmt.Println("                                           TEST RESULTS SUMMARY")
		fmt.Println(strings.Repeat("=", 100))

		grouped := common.GroupResultsByType(summary.Results)
		switch {
		case cfg.EnhancedDisplay():
			common.PrintEnhancedResults(grouped)

		default:
			common.PrintGroupedResults(grouped)
		}

		fmt.Printf("Total tests completed: %d\n", len(summary.Results))
		fmt.Printf("Total test duration: %.1f seconds\n", summary.EndTime.Sub(summary.StartTime).Seconds())
		fmt.Println()
	}

	if cfg.ExportResults() != "" {
		switch err := common.ExportResultsToFile(&summary, cfg.ExportResults()); {
		case err != nil:
			log.Printf("Failed to export results to %s: %v", cfg.ExportResults(), err)

		default:
			fmt.Printf("Results exported to %s\n", cfg.ExportResults())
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
