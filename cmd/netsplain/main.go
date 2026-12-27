package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iqhive/iqlog"
	"github.com/iqhive/netsplain/pkg/api"
	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/bpfmetrics"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/config"
	"github.com/iqhive/netsplain/pkg/pcap"
	"github.com/iqhive/netsplain/pkg/server"
	"github.com/iqhive/netsplain/pkg/trend"
	"github.com/iqhive/netsplain/pkg/ui"
	"github.com/iqhive/netsplain/pkg/version"
)

func main() {
	cfg, err := config.NewConfig()
	if err != nil {
		iqlog.Fatalf("Failed to load configuration: %v", err)
	}
	if cfg.ShowVersion() {
		fmt.Println(version.Get())
		return
	}
	initLogging(cfg)

	if cfg.AnalyzePCAP() != "" {
		os.Exit(runAnalyzePCAP(cfg))
	}

	if cfg.CLIUI() {
		printBanner()
		if err := ui.RunInteractiveUI(cfg); err != nil {
			iqlog.Fatalf("Failed to run interactive UI: %v", err)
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
	fmt.Println("  Start server:  netsplain --server --tcp-port 5201 --udp-port 5201")
	fmt.Println("  Start server with API:  netsplain --server --tcp-port 5201 --udp-port 5201 --api-key=your_secret_key")
	fmt.Println("  Run TCP test:   netsplain --client 192.168.1.10 --tcp")
	fmt.Println("  Run UDP test:   netsplain --client 192.168.1.10 --udp")
	fmt.Println("  Run QUIC test:  netsplain --client 192.168.1.10 --quic")
	fmt.Println("  Add MP-QUIC:    netsplain --client 192.168.1.10 --quic --mp-quic --mp-quic-local-addrs 192.168.1.20,10.0.0.20 (server started with --mp-quic)")
	fmt.Println("  Run MTU test:   netsplain --client 192.168.1.10 --mtu-discovery")
	fmt.Println("  Run DNS test:   netsplain --client 192.168.1.10 --dns --dns-server-ip 8.8.8.8 --dns-queries 20")
	fmt.Println("  Run HTTP test:  netsplain --client --http --http-method GET --http-url https://httpbin.org/get")
	fmt.Println("  Run QoS test:   netsplain --client 192.168.1.10 --qos --qos-mode full")
	fmt.Println("  Run QoS DSCP:   netsplain --client 192.168.1.10 --qos --qos-mode specific --qos-dscp 46")
	fmt.Println("  Enhanced mode:  netsplain --client 192.168.1.10 --enhanced-display")
	fmt.Println("  PCAP capture:   netsplain --client 192.168.1.10 --pcap /tmp/capture.pcap")
	fmt.Println("  Custom filter:  netsplain --client 192.168.1.10 --pcap /tmp/capture.pcap --pcap-filter \"tcp port 5201\"")
	fmt.Println("  Analyze capture: netsplain --analyze-pcap /tmp/netsplain_client_ipv4_<set>.index.json")
	fmt.Println("\nFor more options, use --help")
}

// resolveLogLevel maps the configured log-level string to an iqlog level.
// An empty level falls back to debug when verbose is set, otherwise info.
// Unknown values fall back to info with ok=false so the caller can warn.
func resolveLogLevel(level string, verbose bool) (iqlog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return iqlog.LevelDebug, true
	case "info":
		return iqlog.LevelInfo, true
	case "warn", "warning":
		return iqlog.LevelWarn, true
	case "error":
		return iqlog.LevelError, true
	case "":
		if verbose {
			return iqlog.LevelDebug, true
		}
		return iqlog.LevelInfo, true
	default:
		return iqlog.LevelInfo, false
	}
}

// resolveLogFormat maps the configured log-format string to the JSON-mode
// setting for the logger. An empty format means console.
// Unknown values fall back to console (jsonFormat=false) with ok=false so
// the caller can warn.
func resolveLogFormat(format string) (jsonFormat bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "console", "":
		return false, true
	case "json":
		return true, true
	default:
		return false, false
	}
}

// initLogging applies the configured log level and format to the
// process-global iqlog logger before any server/client/UI dispatch.
// Unknown level/format values fall back to info/console with a warning and
// never panic. Warnings are emitted before the level is applied so a strict
// level cannot hide them.
func initLogging(cfg *config.Config) {
	level, levelOK := resolveLogLevel(cfg.LogLevel(), cfg.Verbose())
	jsonFormat, formatOK := resolveLogFormat(cfg.LogFormat())
	if !levelOK {
		iqlog.Warnf("unknown log level %q, falling back to info", cfg.LogLevel())
	}
	if !formatOK {
		iqlog.Warnf("unknown log format %q, falling back to console", cfg.LogFormat())
	}
	logger := iqlog.Default()
	settings := logger.Config()
	settings.Level = level
	settings.Format = iqlog.FormatConsole
	if jsonFormat {
		settings.Format = iqlog.FormatJSON
	}
	if err := logger.SetConfig(settings); err != nil {
		iqlog.Fatalf("configure logger: %v", err)
	}
}

func printBanner() {
	fmt.Println("┌───────────────────────────────────────────────────────────┐")
	fmt.Println("│                                                           │")
	fmt.Println("│                     N E T S P L A I N                     │")
	fmt.Println("│                                                           │")
	fmt.Println("│             Network Performance Analysis Tool             │")
	fmt.Println("│" + bannerCentre(version.Version(), bannerWidth) + "│")
	fmt.Println("└───────────────────────────────────────────────────────────┘")
	fmt.Println()
}

// bannerWidth is the banner box's inner width in columns.
const bannerWidth = 59

// bannerCentre centres s in width columns, cutting a longer s (a long
// pseudo-version) to fit.
func bannerCentre(s string, width int) string {
	r := []rune(s)
	if len(r) > width-2 {
		r = append(r[:width-3], '…')
	}
	left := (width - len(r)) / 2
	return strings.Repeat(" ", left) + string(r) + strings.Repeat(" ", width-len(r)-left)
}

func runServer(cfg *config.Config) {
	mpquicOpts := serverMPQUICOptions(cfg)
	mpquicListen := ""
	if mpquicOpts != nil {
		mpquicListen = fmt.Sprintf(", %s:%d (MP-QUIC)", cfg.ServerAddress(), mpquicOpts.Port)
	}
	fmt.Printf("Starting NetSplain server on %s:%d (TCP), %s:%d (TLS), %s:%d (UDP), %s:%d (QUIC)%s\n",
		cfg.ServerAddress(), cfg.TCPPort(), cfg.ServerAddress(), cfg.TLSPort(), cfg.ServerAddress(), cfg.UDPPort(), cfg.ServerAddress(), cfg.QUICPort(), mpquicListen)

	if cfg.UseTLS() {
		fmt.Println("TLS encryption enabled")
	}

	// Listening comes first, so an address that is taken ends the command,
	// like any other listener's, before anything has started. Without the
	// API it was asked for, the server would run for clients that cannot
	// reach it.
	var apiListener net.Listener
	if cfg.APIKey() != "" {
		var err error
		if apiListener, err = net.Listen("tcp", cfg.APIAddress()); err != nil {
			iqlog.Fatalf("Failed to start API server: %v", err)
		}
	}

	s := server.NewServer(cfg.ServerAddress(), cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort(), cfg.Verbose(), cfg.ServerTLSListener(), cfg.TLSCertFile(), cfg.TLSKeyFile())
	s.SetTLSRequired(cfg.UseTLS())

	s.SetMPQUIC(mpquicOpts)
	if err := s.Start(); err != nil {
		iqlog.Fatalf("Failed to start server: %v", err)
	}
	switch {
	case s.TLSListening():
		fmt.Printf("TLS listener: on port %d\n", s.GetTLSPort())

	case cfg.ServerTLSListener():
		fmt.Println("TLS listener: off (see warning above)")

	default:
		fmt.Println("TLS listener: off (--tls-listener=false)")
	}
	if line := mpquicListenerLine(mpquicOpts, s.MPQUICListening(), s.GetMPQUICPort()); line != "" {
		fmt.Println(line)
	}

	serverCapture := cfg.PCAPExport()
	serverCaptureAuto := false
	s.SetPCAPFullPackets(cfg.RequestPCAPFullPackets())
	switch {
	case serverCapture != "":
		switch err := s.StartPCAPCapture(serverCapture, nil); {
		case err != nil:
			logCaptureFailure(false, err, "")
			serverCapture = ""

		case cfg.Verbose():
			fmt.Printf("Started server PCAP capture to %s\n", serverCapture)
		}

	case cfg.PCAPAuto() && pcap.LiveCaptureSupported():
		rot := autoRotation(cfg, "netsplain_server_", pcap.DefaultServerRotation())
		switch err := s.StartPCAPRing(rot, nil); {
		case err != nil:
			logCaptureFailure(true, err, "")

		default:
			serverCaptureAuto = true
			if cfg.Verbose() {
				fmt.Printf("Started server PCAP capture (rotating) to %s\n", filepath.Join(rot.Dir, rot.Prefix+"*.pcap"))
			}
		}
	}

	var apiServer *api.API
	switch {
	case cfg.APIKey() != "":
		fmt.Printf("Starting API server on %s\n", cfg.APIAddress())

		authManager, err := auth.NewAuthManager(cfg.APIKey(), cfg.APIAdminKey(), cfg.APIRateLimit(), cfg.APIAuditLog())
		if err != nil {
			iqlog.Fatalf("Failed to create authentication manager: %v", err)
		}

		apiServer = api.NewAPI(authManager)
		apiServer.AdoptServer(s)

		if storePath := cfg.Store(); storePath != "" {
			trendStore, err := trend.NewCSVStore(storePath)
			if err != nil {
				iqlog.Fatalf("Failed to open trend store: %v", err)
			}
			if err := apiServer.SetTrendStore(trendStore, storePath+".jobs.json"); err != nil {
				iqlog.Fatalf("Failed to load scheduled jobs: %v", err)
			}
			fmt.Printf("Scheduled testing enabled: trend store %s\n", storePath)

			if cfg.AnomalyAlert() {
				threshold, err := cfg.AnomalyThresholdValue()
				if err != nil {
					iqlog.Fatalf("Invalid anomaly-threshold: %v", err)
				}
				apiServer.SetAlertDefaults(true, cfg.AlertWebhook(), threshold)
				fmt.Printf("Anomaly alerting enabled: threshold %.2f std devs\n", threshold)
			}
		}

		go func() {
			if err := apiServer.StartHTTPServer(apiListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				iqlog.Errorf("API server error: %v", err)
			}
		}()

	default:
		fmt.Println("API server not started: No API key configured. Set the 'api_key' parameter to enable the API server.")
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan
	// Another signal ends the process, should the shutdown hang.
	signal.Stop(sigChan)

	fmt.Println("\nShutting down server...")

	if apiServer != nil {
		switch err := apiServer.StopHTTPServer(); {
		case err != nil:
			iqlog.Errorf("Error stopping API server: %v", err)

		case cfg.Verbose():
			fmt.Printf("API server stopped\n")
		}
	}

	if s.IsPCAPActive() {
		switch err := s.StopPCAPCapture(); {
		case err != nil:
			iqlog.Errorf("Failed to stop server PCAP capture: %v", err)

		case cfg.Verbose():
			fmt.Printf("Stopped server PCAP capture\n")
		}
	}
	switch {
	case serverCaptureAuto:
		if line := describeRing("Server packet capture", s.PCAPRingSummary()); line != "" {
			fmt.Println(line)
		}

	case serverCapture != "":
		fmt.Println(describeSavedCapture("Server packet capture", serverCapture))
	}

	if err := s.Stop(); err != nil {
		iqlog.Errorf("Error stopping server: %v", err)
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

// selectClientTests returns the tests a client run performs: the ones
// selected by flag, or the default set when none was and --all-tests is on.
// The default set includes the TLS Fast Open test even without --use-tls,
// because TLS listeners are enabled by default; implicitTLS
// reports that it was added that way, so the run skips it (instead of
// failing it) against a server without a TLS listener. An explicit
// --tls-fastopen, or --use-tls, keeps it a hard failure.
func selectClientTests(cfg *config.Config) (tests []common.TestType, implicitTLS bool) {
	if cfg.TCPTest() {
		tests = append(tests, common.TCPTest)
	}
	if cfg.TCPFastOpenTest() {
		tests = append(tests, common.TCPFastOpenTest)
	}
	if cfg.TLSFastOpenTest() {
		tests = append(tests, common.TLSFastOpenTest)
	}
	if cfg.MTUDiscovery() && cfg.MTU() == 0 {
		tests = append(tests, common.MTUTest)
	}
	if cfg.UDPTest() {
		tests = append(tests, common.UDPTest)
	}
	if cfg.QUICTest() {
		tests = append(tests, common.QUICTest)
	}
	if cfg.HTTPTest() {
		tests = append(tests, common.HTTPTest)
	}
	if cfg.BufferbloatTest() {
		tests = append(tests, common.BufferbloatTest)
	}
	if cfg.DNSTest() {
		tests = append(tests, common.DNSTest)
	}
	if cfg.QoSTest() {
		tests = append(tests, common.QoSTest)
	}
	if cfg.TCPMSSClampDetect() {
		tests = append(tests, common.MSSClampTest)
	}

	if len(tests) == 0 && cfg.AllTests() {
		if cfg.MTU() == 0 {
			tests = append(tests, common.MTUTest)
		}
		tests = append(tests, common.QoSTest)
		tests = append(tests, common.DNSTest)
		tests = append(tests, common.TCPFastOpenTest)
		tests = append(tests, common.TLSFastOpenTest)
		implicitTLS = !cfg.UseTLS()
		tests = append(tests, common.UDPTest)
		tests = append(tests, common.QUICTest)
		tests = append(tests, common.HTTPTest)
		tests = append(tests, common.BufferbloatTest)
	}
	if cfg.MPQUICEnabled() {
		tests = append(tests, common.MPQUICTest)
	}
	return tests, implicitTLS
}

// serverMPQUICOptions is the server's MP-QUIC listener setting for
// server.SetMPQUIC: nil (off, the default) unless --mp-quic is set. The
// local addresses are a client setting and are dropped.
func serverMPQUICOptions(cfg *config.Config) *common.MPQUICOptions {
	if !cfg.MPQUICEnabled() {
		return nil
	}
	o := cfg.RequestMPQUIC().WithDefaults(true)
	o.LocalAddrs = nil
	return &o
}

// mpquicListenerLine describes an enabled MP-QUIC listener's port, ALPN,
// scheduler and path limit, or its startup failure. Disabled listeners
// produce no line.
func mpquicListenerLine(opts *common.MPQUICOptions, listening bool, port int) string {
	switch {
	case opts == nil:
		return ""
	case !listening:
		return "MP-QUIC listener: off (see warning above)"
	}
	o := opts.WithDefaults(false)
	return fmt.Sprintf("MP-QUIC listener: on UDP port %d (ALPN %s, scheduler %s, max %d paths)", port, common.MPQUICALPN, o.Scheduler, o.MaxPaths)
}

// clientPortsLabel lists the server ports in the client's connecting
// banner: TCP/TLS/UDP/QUIC, plus the MP-QUIC port when --mp-quic is set.
func clientPortsLabel(cfg *config.Config) string {
	label := fmt.Sprintf("ports %d/%d/%d/%d", cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort())
	if cfg.MPQUICEnabled() {
		label += fmt.Sprintf(", MP-QUIC %d", cfg.MPQUICPort())
	}
	return label
}

// mpquicCompletion is the detail of the MP-QUIC test's completion line,
// "2 paths, round-robin", and its degradation note (the upload's, plus
// the download's when it says something else), "" when there is none.
func mpquicCompletion(r *common.TestResult) (detail, note string) {
	info := r.MPQUIC
	if info == nil {
		return "no path report", ""
	}
	paths := fmt.Sprintf("%d paths", len(info.Paths))
	switch {
	case !info.Negotiated:
		paths = "single path"
	case len(info.Paths) == 1:
		paths = "1 path"
	}
	detail = paths
	if info.Scheduler != "" {
		detail += ", " + info.Scheduler
	}
	note = info.Note
	if r.Download != nil && r.Download.MPQUIC != nil && r.Download.MPQUIC.Note != "" && r.Download.MPQUIC.Note != note {
		if note != "" {
			note += "; "
		}
		note += r.Download.MPQUIC.Note
	}
	return detail, note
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
			iqlog.Errorf("GetClientAddresses: %v", err)
			fmt.Printf("Error: --client must be in the form <server:port> and a valid IP, got '%s'\n", cfg.Client())
			os.Exit(1)
		}
		if err := applyClientPort(cfg); err != nil {
			fmt.Printf("Error: --client: %v\n", err)
			os.Exit(1)
		}
	}

	if cfg.Client() != "" {
		ports := clientPortsLabel(cfg)
		switch {
		case ipv4.IsValid() && ipv6.IsValid():
			fmt.Printf("NetSplain client connecting to %s (%s), IPv4 (%s) and IPv6 (%s)\n", host, ports, ipv4.String(), ipv6.String())

		case ipv4.IsValid():
			fmt.Printf("NetSplain client connecting to %s (%s), IPv4 (%s)\n", host, ports, ipv4.String())

		case ipv6.IsValid():
			fmt.Printf("NetSplain client connecting to %s (%s), IPv6 (%s)\n", host, ports, ipv6.String())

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
	summary.NetsplainVersion = version.Version()
	summary.ServerAddress = host
	summary.ServerTCPPort = cfg.TCPPort()
	summary.ServerTLSPort = cfg.TLSPort()
	summary.ServerUDPPort = cfg.UDPPort()
	summary.ServerQUICPort = cfg.QUICPort()
	if cfg.MPQUICEnabled() {
		summary.ServerMPQUICPort = cfg.MPQUICPort()
	}
	summary.StartTime = time.Now()
	// testsEnd is when the last address's tests ended; the summary ends
	// there. testTime times the tests alone, invElapsed the investigations.
	var testsEnd time.Time
	var testTime stopwatch
	var invElapsed time.Duration
	// savedCaptures name the capture files the run leaves behind, printed
	// after the results (see capture.go for the policy).
	var savedCaptures []string

	enabledTests, implicitTLSFastOpen := selectClientTests(cfg)
	baseMTUHint := cfg.MTUHint()
	if cfg.MTU() > 0 {
		baseMTUHint = cfg.MTU()
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	interruption := watchInterruption(sigChan, func() { signal.Stop(sigChan) })
	defer func() {
		signal.Stop(sigChan)
		close(sigChan)
	}()
	// Asked before every size of a test too: each can take --duration twice.
	shouldRun := func(t common.TestType) bool {
		return testEnabled(enabledTests, t) && !interruption.interrupted()
	}
	// Failed tests are recorded on the summary (and decide the exit status)
	// instead of vanishing from the JSON and export with an exit code of 0.
	var failMu sync.Mutex
	recordFailure := func(what string, err error) {
		if stopped := context.Cause(interruption.ctx); stopped != nil {
			err = stopped
		}
		iqlog.Errorf("%s failed: %v", what, err)
		failMu.Lock()
		summary.Errors = append(summary.Errors, fmt.Sprintf("%s: %v", what, err))
		failMu.Unlock()
	}

	switch {
	case cfg.Client() == "" && (shouldRun(common.DNSTest) || shouldRun(common.HTTPTest)):
		fmt.Println("Running standalone DNS/HTTP tests...")
		testTime.start(time.Now())
		c := client.NewClient("", 0, 0, 0, 0, cfg.DNSServerPort(), cfg.DNSServerIP(), cfg.Verbose(), cfg.UseTLS(), cfg.UseIPv6(), cfg.TLSVerifyCert(), cfg.TLSSessionResume(), cfg)
		c.SetContext(interruption.ctx)

		if shouldRun(common.DNSTest) {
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
				recordFailure("DNS test", err)

			default:
				summary.Results = append(summary.Results, *result)
				fmt.Printf("✓ DNS test completed\n")
			}
		}

		if shouldRun(common.HTTPTest) && cfg.HTTPURL() != "" {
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
				recordFailure("HTTP test", err)

			default:
				summary.Results = append(summary.Results, *result)
				fmt.Printf("✓ HTTP test completed\n")
			}
		}
		testTime.stop(time.Now())

	default:
		addresses := []struct {
			label string
			addr  string
		}{}

		if ipv4.IsValid() {
			addresses = append(addresses, struct {
				label string
				addr  string
			}{"IPv4", ipv4.String()})
		}

		if ipv6.IsValid() && (cfg.UseIPv6() || !ipv4.IsValid()) {
			addresses = append(addresses, struct {
				label string
				addr  string
			}{"IPv6", ipv6.String()})
		}

		userSmallPayload := cfg.SmallPayloadSize()
		userMediumPayload := cfg.MediumPayloadSize()
		userLargePayload := cfg.LargePayloadSize()
		announcedInvestigate := false

		for addrIdx, a := range addresses {
			if a.addr == "<invalid>" || a.addr == "" || a.addr == "invalid IP" {
				continue
			}
			if interruption.interrupted() {
				break
			}
			fmt.Printf("\n--- Testing %s address: %s ---\n", a.label, a.addr)

			mtuHint := baseMTUHint

			firstResultForAddr := len(summary.Results)
			c := client.NewClient(a.addr, cfg.TCPPort(), cfg.TLSPort(), cfg.UDPPort(), cfg.QUICPort(), cfg.DNSServerPort(), cfg.DNSServerIP(), cfg.Verbose(), cfg.UseTLS(), cfg.UseIPv6(), cfg.TLSVerifyCert(), cfg.TLSSessionResume(), cfg)
			c.SetContext(interruption.ctx)

			addrCapture := cfg.PCAPExport()
			addrCaptureAuto := false
			addrStart := time.Now()
			// addrInvestigations are this pass's investigation results,
			// which label their flows in the capture analysis.
			var addrInvestigations []common.TestResult
			switch {
			case addrCapture != "":
				if len(addresses) > 1 {
					addrCapture = pcapPathForAddress(addrCapture, a.label)
				}
				switch err := c.StartPCAPCapture(addrCapture, enabledTests); {
				case err != nil:
					logCaptureFailure(false, err, "")
					addrCapture = ""

				case cfg.Verbose():
					fmt.Printf("Started PCAP capture to %s\n", addrCapture)
				}

			case cfg.PCAPAuto() && pcap.LiveCaptureSupported():
				rot := autoRotation(cfg, "netsplain_client_"+strings.ToLower(a.label)+"_", pcap.DefaultClientRotation())
				switch err := c.StartPCAPRing(rot, enabledTests); {
				case err != nil:
					missing := ""
					if cfg.PCAPAnalyze() {
						missing = "the PCAP analysis"
					}
					logCaptureFailure(true, err, missing)

				default:
					addrCaptureAuto = true
					if cfg.Verbose() {
						fmt.Printf("Started PCAP capture (rotating) to %s\n", filepath.Join(rot.Dir, rot.Prefix+"*.pcap"))
					}
				}
			}

			var kernelMetrics *bpfmetrics.Collector
			if cfg.UseBPF() || cfg.UseXDP() {
				kernelMetrics = startBPFMetrics(cfg, a.label, a.addr)
			}

			fmt.Println("\n--- Starting parallel low-bandwidth tests ---")
			testTime.start(time.Now())
			var wg sync.WaitGroup
			var resultsMutex sync.Mutex

			switch {
			case shouldRun(common.MTUTest):
				wg.Add(1)
				go func() {
					defer wg.Done()
					fmt.Println("\nRunning MTU discovery...")
					mtu, err := c.DiscoverMTU()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("MTU discovery for %s", a.label), err)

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

			if shouldRun(common.QoSTest) {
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
						AllDSCP:        cfg.QoSAllDSCP(),
					})
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("QoS test for %s", a.label), err)

					default:
						resultsMutex.Lock()
						summary.Results = append(summary.Results, *result)
						resultsMutex.Unlock()
						fmt.Printf("✓ QoS test completed\n")
					}
				}()
			}

			if addrIdx == 0 && shouldRun(common.DNSTest) {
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
						recordFailure(fmt.Sprintf("DNS test for %s", a.label), err)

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

			smallPayload, mediumPayload, largePayload := tcpPayloadSizes(mtuHint, strings.Contains(a.addr, ":"), userSmallPayload, userMediumPayload, userLargePayload)

			oneWay := cfg.RequestOneWay()
			legs := throughputLegs(oneWay)
			progress := legProgress(oneWay, common.PrintProgress)

			if shouldRun(common.TCPTest) || shouldRun(common.TCPFastOpenTest) || shouldRun(common.TLSFastOpenTest) {
				printFastOpenReadiness(interruption.ctx, c, a.addr)
				probe := c.FastOpenProbeFor(a.addr)

				fmt.Printf("Congestion control: %s\n", describeCongestionReadiness(common.ReadCongestionHostInfo(), probe))

				line, serverVersion := describeVersions(version.Version(), probe)
				fmt.Printf("NetSplain: %s\n", line)
				if serverVersion != "" {
					if summary.ServerVersions == nil {
						summary.ServerVersions = map[string]string{}
					}
					summary.ServerVersions[a.addr] = serverVersion
				}
			}

			if shouldRun(common.TCPTest) {
				fmt.Printf("\nRunning TCP tests (%s)...\n", legs)

				if cfg.AllTestSizes() {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.SmallTest,
						PayloadSize: smallPayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Small TCP test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small TCP test completed\n")
						noteFastOpenStall(result)
					}
				}
				if cfg.AllTestSizes() && shouldRun(common.TCPTest) {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.MediumTest,
						PayloadSize: mediumPayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Medium TCP test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium TCP test completed\n")
						noteFastOpenStall(result)
					}
				}

				if shouldRun(common.TCPTest) {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.LargeTest,
						PayloadSize: largePayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Large TCP test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Large TCP test completed\n")
						noteFastOpenStall(result)
					}
				}
			}

			if shouldRun(common.TCPFastOpenTest) {
				fmt.Printf("\nRunning TCP Fast Open tests (%s)...\n", legs)

				if cfg.AllTestSizes() {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.SmallTest,
						PayloadSize: smallPayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Small TCP Fast Open test for %s", a.label), err)

					default:
						labelFastOpenResult(result, common.TCPFastOpenTest)
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small TCP Fast Open test completed\n")
						noteFastOpenStall(result)
					}
				}
				if cfg.AllTestSizes() && shouldRun(common.TCPFastOpenTest) {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.MediumTest,
						PayloadSize: mediumPayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Medium TCP Fast Open test for %s", a.label), err)

					default:
						labelFastOpenResult(result, common.TCPFastOpenTest)
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium TCP Fast Open test completed\n")
						noteFastOpenStall(result)
					}
				}

				if shouldRun(common.TCPFastOpenTest) {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.LargeTest,
						PayloadSize: largePayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Large TCP Fast Open test for %s", a.label), err)

					default:
						labelFastOpenResult(result, common.TCPFastOpenTest)
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Large TCP Fast Open test completed\n")
						noteFastOpenStall(result)
					}
				}
			}

			runTLSFastOpen := shouldRun(common.TLSFastOpenTest)
			if runTLSFastOpen && implicitTLSFastOpen {
				if err := c.CheckTLSReachability(); err != nil {
					fmt.Printf("\nSkipping TLS Fast Open tests for %s: %v\n", a.label, err)
					runTLSFastOpen = false
				}
			}
			if runTLSFastOpen && shouldRun(common.TLSFastOpenTest) {
				fmt.Printf("\nRunning TLS Fast Open tests (%s)...\n", legs)

				if cfg.AllTestSizes() {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.SmallTest,
						PayloadSize: smallPayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						UseTLS:      true,
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Small TLS Fast Open test for %s", a.label), err)

					default:
						labelFastOpenResult(result, common.TLSFastOpenTest)
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small TLS Fast Open test completed\n")
						noteFastOpenStall(result)
					}
				}
				if cfg.AllTestSizes() && shouldRun(common.TLSFastOpenTest) {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.MediumTest,
						PayloadSize: mediumPayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						UseTLS:      true,
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Medium TLS Fast Open test for %s", a.label), err)

					default:
						labelFastOpenResult(result, common.TLSFastOpenTest)
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium TLS Fast Open test completed\n")
						noteFastOpenStall(result)
					}
				}

				if shouldRun(common.TLSFastOpenTest) {
					result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
						Size:        common.LargeTest,
						PayloadSize: largePayload,
						Parallel:    cfg.Parallel(),
						Duration:    cfg.Duration(),
						BufferSize:  cfg.TCPBufferSize(),
						UseFastOpen: true,
						UseTLS:      true,
						MTUHint:     mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Large TLS Fast Open test for %s", a.label), err)

					default:
						labelFastOpenResult(result, common.TLSFastOpenTest)
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Large TLS Fast Open test completed\n")
						noteFastOpenStall(result)
					}
				}
			}

			runUDP := shouldRun(common.UDPTest)
			if runUDP {
				if err := c.CheckUDPReachability(); err != nil {
					fmt.Printf("\nSkipping UDP tests for %s: %v\n", a.label, err)
					runUDP = false
				}
			}
			if runUDP && shouldRun(common.UDPTest) {
				fmt.Printf("\nRunning UDP tests (%s)...\n", legs)

				if cfg.AllTestSizes() {
					result, err := c.RunUDPTestWithProgress(common.UDPTestParams{
						Size:        common.SmallTest,
						PayloadSize: userSmallPayload,
						Duration:    cfg.Duration(),
						Bandwidth:   cfg.UDPBandwidth(),
						MTU:         mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Small UDP test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small UDP test completed\n")
					}
				}
				if cfg.AllTestSizes() && shouldRun(common.UDPTest) {
					result, err := c.RunUDPTestWithProgress(common.UDPTestParams{
						Size:        common.MediumTest,
						PayloadSize: userMediumPayload,
						Duration:    cfg.Duration(),
						Bandwidth:   cfg.UDPBandwidth(),
						MTU:         mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Medium UDP test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium UDP test completed\n")
					}
				}

				largeUDPPayload := userLargePayload
				if largeUDPPayload == 0 {
					largeUDPPayload = cfg.UDPPacketSize()
				}
				if shouldRun(common.UDPTest) {
					result, err := c.RunUDPTestWithProgress(common.UDPTestParams{
						Size:        common.LargeTest,
						PayloadSize: largeUDPPayload,
						Duration:    cfg.Duration(),
						Bandwidth:   cfg.UDPBandwidth(),
						MTU:         mtuHint,
					}, progress, nil)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Large UDP test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Large UDP test completed\n")
					}
				}
			}

			if shouldRun(common.QUICTest) {
				fmt.Printf("\nRunning QUIC tests (%s)...\n", legs)

				if cfg.AllTestSizes() {
					result, err := c.RunQUICTestWithProgress(common.QUICTestParams{
						Size:     common.SmallTest,
						Duration: cfg.Duration(),
					}, progress)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Small QUIC test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Small QUIC test completed\n")
					}
				}
				if cfg.AllTestSizes() && shouldRun(common.QUICTest) {
					result, err := c.RunQUICTestWithProgress(common.QUICTestParams{
						Size:     common.MediumTest,
						Duration: cfg.Duration(),
					}, progress)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Medium QUIC test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Medium QUIC test completed\n")
					}
				}

				if shouldRun(common.QUICTest) {
					result, err := c.RunQUICTestWithProgress(common.QUICTestParams{
						Size:     common.LargeTest,
						Duration: cfg.Duration(),
					}, progress)
					common.ClearProgress()
					switch {
					case err != nil:
						recordFailure(fmt.Sprintf("Large QUIC test for %s", a.label), err)

					default:
						summary.Results = append(summary.Results, *result)
						fmt.Printf("✓ Large QUIC test completed\n")
					}
				}
			}

			if shouldRun(common.MPQUICTest) {
				fmt.Printf("\nRunning MP-QUIC test (%s)...\n", legs)
				result, err := c.RunMPQUICTestWithProgress(common.QUICTestParams{
					Size:     common.LargeTest,
					Duration: cfg.Duration(),
				}, progress)
				common.ClearProgress()
				switch {
				case err != nil:
					recordFailure(fmt.Sprintf("MP-QUIC test for %s", a.label), err)

				default:
					summary.Results = append(summary.Results, *result)
					detail, note := mpquicCompletion(result)
					fmt.Printf("✓ MP-QUIC test completed (%s)\n", detail)
					if note != "" {
						fmt.Printf("  ! MP-QUIC: %s\n", note)
					}
				}
			}

			if addrIdx == 0 && shouldRun(common.HTTPTest) && cfg.HTTPURL() != "" {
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
					recordFailure(fmt.Sprintf("HTTP test for %s", a.label), err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ HTTP test completed\n")
				}
			}

			if shouldRun(common.BufferbloatTest) {
				fmt.Printf("\nRunning Bufferbloat test (Load:%s Test:%s) ...\n", cfg.BBProtoLoad(), cfg.BBProtoTest())
				result, err := c.RunBufferbloatTestWithProgress(common.BufferbloatTestParams{
					Duration:         cfg.BBDuration(),
					BaselineProbeHz:  cfg.BBProbeHz(),
					LoadBandwidth:    cfg.BBLoadBandwidth(),
					LoadPacketSize:   cfg.BBLoadPacketSize(),
					ProtoTest:        cfg.BBProtoTest(),
					ProtoLoad:        cfg.BBProtoLoad(),
					EnablePCAP:       cfg.BBPCAP(),
					Uplink:           cfg.BBUplink(),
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
					recordFailure(fmt.Sprintf("Bufferbloat test for %s", a.label), err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ Bufferbloat test completed\n")
				}
			}

			if shouldRun(common.MSSClampTest) {
				fmt.Println("\nRunning TCP MSS clamp detection...")
				result, err := c.RunMSSClampTest(common.MSSClampTestParams{})
				switch {
				case err != nil:
					recordFailure(fmt.Sprintf("MSS clamp detection for %s", a.label), err)

				default:
					summary.Results = append(summary.Results, *result)
					fmt.Printf("✓ MSS clamp detection completed\n")
				}
			}

			resultsMutex.Lock()
			stampResultAddresses(summary.Results[firstResultForAddr:], a.addr)
			resultsMutex.Unlock()

			testsEnd = time.Now()
			testTime.stop(testsEnd)

			// Before the investigations: they drop, reset and TTL-limit
			// packets on purpose.
			if kernelMetrics != nil {
				summary.BPFMetrics = append(summary.BPFMetrics, kernelMetrics.Stop())
			}

			if !interruption.interrupted() {
				if cfg.Investigate() && !announcedInvestigate {
					fmt.Println("\nInvestigations: --investigate set, running all modes")
					announcedInvestigate = true
				}
				invStart := time.Now()
				problems, invs := investigateAddress(c, investigateMode(cfg), a.addr, summary.Results[firstResultForAddr:], interruption)
				invElapsed += time.Since(invStart)

				pinRunCapture(c, addrStart, problems, len(invs))
				summary.Problems = append(summary.Problems, problems...)
				summary.Investigations = append(summary.Investigations, invs...)
				addrInvestigations = invs
			}

			if cfg.PCAPAnalyze() && (addrCaptureAuto || addrCapture != "") && c.IsPCAPActive() && !interruption.interrupted() {
				ctx, cancel := contextUntil(interruption.finish)
				an := analyzeAddressCapture(ctx, c, a.label, a.addr, addrStart, summary.Results[firstResultForAddr:], addrInvestigations,
					serverPorts{TCP: cfg.TCPPort(), TLS: cfg.TLSPort(), UDP: cfg.UDPPort(), QUIC: cfg.QUICPort(),
						MPQUIC: cfg.MPQUICPort(), DNS: cfg.DNSServerPort(), UseTLS: cfg.UseTLS()})
				cancel()
				if an != nil {
					summary.PCAPAnalysis = append(summary.PCAPAnalysis, *an)
					if reason := analysisPinReason(an); reason != "" {
						c.PinPCAPCapture(addrStart, time.Now(), pcap.PinLoss, reason)
					}
					fmt.Printf("✓ PCAP analysis of the %s: %d packets, %d findings (%d notable) in %.2f s\n",
						an.Label, an.Packets, len(an.Findings), len(an.Notable()), an.AnalysisMs/1000)
				}
			}

			if c.IsPCAPActive() {
				switch err := c.StopPCAPCapture(); {
				case err != nil:
					iqlog.Errorf("Failed to stop PCAP capture: %v", err)

				case cfg.Verbose():
					fmt.Printf("Stopped PCAP capture\n")
				}
			}

			switch {
			case addrCaptureAuto:
				if line := describeRing(a.label+" packet capture", c.PCAPRingSummary()); line != "" {
					savedCaptures = append(savedCaptures, line)
				}

			case addrCapture != "":
				savedCaptures = append(savedCaptures, describeSavedCapture(a.label+" packet capture", addrCapture))
			}
		}
	}

	summary.EndTime = time.Now()
	if !testsEnd.IsZero() {
		summary.EndTime = testsEnd
	}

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
		fmt.Printf("Total test duration: %.1f seconds\n", testTime.total.Seconds())
		if invElapsed > 0 && len(summary.Investigations) > 0 {
			fmt.Printf("Investigations took another %.1f seconds\n", invElapsed.Seconds())
		}
		fmt.Println()
	}

	common.PrintInvestigationResults(summary.Problems, summary.Investigations)
	common.PrintPCAPAnalysis(summary.PCAPAnalysis, false)
	common.PrintBPFMetrics(summary.BPFMetrics)

	outputLost := false
	if cfg.ExportResults() != "" {
		switch err := common.ExportResultsToFile(&summary, cfg.ExportResults()); {
		case err != nil:
			iqlog.Errorf("Failed to export results to %s: %v", cfg.ExportResults(), err)
			outputLost = true

		default:
			fmt.Printf("Results exported to %s\n", cfg.ExportResults())
		}
	}

	for _, line := range savedCaptures {
		fmt.Println(line)
	}

	if cfg.JSONOutput() {
		jsonData, err := json.MarshalIndent(summary, "", "  ")
		switch {
		case err != nil:
			iqlog.Errorf("Failed to generate JSON output: %v", err)
			outputLost = true

		default:
			fmt.Println("\nJSON Results:")
			if _, err := fmt.Println(string(jsonData)); err != nil {
				iqlog.Errorf("Failed to write the JSON output: %v", err)
				outputLost = true
			}
		}
	}

	status := clientExitStatus(interruption.interrupted(), len(summary.Results), len(summary.Errors), outputLost)
	switch {
	case len(summary.Results) == 0 && status != exitInterrupted:
		iqlog.Errorf("No test produced a result")
	case len(summary.Errors) > 0 && status != exitInterrupted:
		iqlog.Errorf("%d of the selected tests failed", len(summary.Errors))
	}
	if status != 0 {
		os.Exit(status)
	}
}

// Exit statuses of a client run, as the README lists them.
const (
	exitNoResult    = 1
	exitTestsFailed = 2
	exitInterrupted = 130
)

// clientExitStatus is the exit status of a client run with this many
// results and failed tests. outputLost says that the results did not get
// where --export-results or --json was to put them: whoever reads them
// there has none.
func clientExitStatus(interrupted bool, results, failed int, outputLost bool) int {
	switch {
	case interrupted:
		return exitInterrupted
	case results == 0 || outputLost:
		return exitNoResult
	case failed > 0:
		return exitTestsFailed
	}
	return 0
}

// tcpPayloadSizes returns the small/medium/large TCP payload sizes for an
// address: the user-supplied values when set, otherwise sizes aligned to the
// MSS implied by the MTU and the IP+TCP header overhead.
func tcpPayloadSizes(mtuHint int, ipv6 bool, small, medium, large int) (int, int, int) {
	overhead := 40
	if ipv6 {
		overhead = 60
	}
	mss := mtuHint - overhead
	if mss < 1 {
		mss = 1
	}
	if small == 0 {
		small = mss
		if small > 1460 {
			small = 1460
		}
	}
	if medium == 0 {
		medium = (64 * 1024) / mss * mss
	}
	if large == 0 {
		large = (1024 * 1024) / mss * mss
	}
	return small, medium, large
}

// stampResultAddresses records the server address a batch of results was
// measured against, on the upload leg and its nested download leg alike, so
// per-address grouping and the JSON export show both legs under one server.
// DNS and HTTP results are skipped: they were measured against the DNS
// server / URL, not this address.
func stampResultAddresses(results []common.TestResult, addr string) {
	for i := range results {
		if t := results[i].Type; t == common.DNSTest || t == common.HTTPTest {
			continue
		}
		results[i].SetAddress(addr)
	}
}

// throughputLegs names the legs a throughput test is about to measure, for
// the phase banners: a bidirectional run takes about twice --duration, and
// the banner is where an operator watching the run learns why.
func throughputLegs(oneWay bool) string {
	if oneWay {
		return "upload only"
	}
	return "upload + download"
}

// legProgress returns a throughput progress callback. It labels upload
// reports for bidirectional runs; download reports already carry their
// label. One-way runs use undirected labels. print supplies the output sink.
func legProgress(oneWay bool, print common.ProgressCallback) common.ProgressCallback {
	if oneWay {
		return print
	}
	return func(p common.TestProgress) {
		if p.Direction == "" {
			p.Direction = common.DirectionUpload
		}
		print(p)
	}
}

// labelFastOpenResult marks a result as a Fast Open measurement only when
// the client actually attempted Fast Open. When it fell back to a plain
// TCP/TLS run (Fast Open unavailable or disabled) the result keeps its plain
// type and the fallback is logged, instead of the run being presented under
// a Fast Open heading. The nested download leg is relabelled with it, so
// both legs of one measurement always carry the same type.
func labelFastOpenResult(result *common.TestResult, fastOpenType common.TestType) {
	if result.FastOpenAttempted {
		result.SetType(fastOpenType)
		return
	}
	iqlog.Warnf("%s test ran without Fast Open (unavailable or disabled); reporting it as a plain %s result", fastOpenType, result.Type)
}

// applyClientPort makes the TCP and UDP tests use the port in --client
// host:port, if there is one (see config.PortsFor).
func applyClientPort(cfg *config.Config) error {
	tcp, udp, err := cfg.PortsFor(cfg.Client())
	if err != nil {
		return err
	}
	if tcp == cfg.TCPPort() && udp == cfg.UDPPort() {
		return nil
	}
	if err := cfg.Set("tcp-port", tcp); err != nil {
		return err
	}
	if err := cfg.Set("udp-port", udp); err != nil {
		return err
	}
	iqlog.Infof("Using TCP port %d and UDP port %d for --client %s", tcp, udp, cfg.Client())
	return nil
}

// pcapPathForAddress inserts the address family label before the file
// extension so dual-stack runs do not overwrite each other's capture.
func pcapPathForAddress(path, label string) string {
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + "_" + strings.ToLower(label) + ext
}

// investigateMode is the CLI's investigation mode: detector-triggered
// (auto) by default, every mode with --investigate.
func investigateMode(cfg *config.Config) common.InvestigateMode {
	if cfg.Investigate() {
		return common.InvestigateAll
	}
	return common.InvestigateAuto
}

// stopwatch adds up stretches of time and leaves out what lies between
// them: each address's tests, but not the analysis, investigations and
// captures that follow them.
type stopwatch struct {
	total time.Duration
	since time.Time
}

func (s *stopwatch) start(now time.Time) { s.since = now }
func (s *stopwatch) stop(now time.Time)  { s.total += now.Sub(s.since) }

// investigateAddress runs the investigations for one address after its
// tests and returns the detected problems and the investigation results.
// A banner names the address and why it is being investigated, printed only
// when a mode actually runs; each mode's status lines follow it. The first
// Ctrl-C cancels the investigation's context, which also stops the existing
// tests the wrapped modes drive through the client.
func investigateAddress(c *client.Client, mode common.InvestigateMode, addr string, results []common.TestResult, interruption *interruption) ([]common.DetectedProblem, []common.TestResult) {
	ctx, cancel := contextUntil(interruption.finish)
	defer cancel()

	c.SetContext(ctx)
	defer c.SetContext(interruption.ctx)

	reason := investigationReason(mode, c.DetectProblems(addr, results))
	var mu sync.Mutex
	announced := false
	return c.RunInvestigations(ctx, client.InvestigationOptions{
		Mode:    mode,
		Address: addr,
		Results: results,
		Progress: func(mode, status string) {
			mu.Lock()
			defer mu.Unlock()
			if !announced {
				fmt.Printf("\n--- Investigating %s (%s) ---\n", addr, reason)
				announced = true
			}
			fmt.Printf("  [investigate %s] %s\n", mode, status)
		},
	})
}

// investigationReason says why an address is being investigated: the
// path problems that triggered it, or --investigate.
func investigationReason(mode common.InvestigateMode, problems []common.DetectedProblem) string {
	if mode == common.InvestigateAll {
		return "--investigate"
	}
	var kinds []string
	seen := map[string]bool{}
	for _, p := range problems {
		if !p.Investigate || seen[p.Kind] {
			continue
		}
		seen[p.Kind] = true
		kinds = append(kinds, p.Kind)
	}
	if len(kinds) == 0 {
		return "problem detected"
	}
	return strings.Join(kinds, ", ")
}

// printFastOpenReadiness prints the per-address TCP Fast Open readiness
// line from the startup probe (run here when not cached yet), followed by
// any host-configuration warning with its fix.
func printFastOpenReadiness(ctx context.Context, c *client.Client, addr string) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	summary, warnings := client.DescribeFastOpenReadiness(c.FastOpenReadiness(ctx, addr))
	fmt.Printf("\nTCP Fast Open: %s\n", summary)
	for _, w := range warnings {
		fmt.Printf("  Warning: %s\n", w)
	}
}

// describeVersions is the per-address build line, "client dev; server
// dev (linux)", from the startup probe's ServerInfo, and the server's
// version for the summary ("" when the probe did not reach it).
func describeVersions(client string, probe *common.FastOpenProbe) (line, server string) {
	switch {
	case probe != nil && probe.LegacyServer:
		return "client " + client + "; server unknown (older netsplain server)", "unknown"
	case probe == nil || probe.Server == nil:
		return "client " + client + "; server not probed", ""
	}
	server = probe.Server.Version
	if server == "" {
		server = version.Dev
	}
	label := server
	if probe.Server.OS != "" {
		label += " (" + probe.Server.OS + ")"
	}
	return "client " + client + "; server " + label, server
}

// describeCongestionReadiness is the per-address congestion-control line:
// this host's default and the server's, from the startup probe's
// ServerInfo.Congestion. The tables report what each leg's socket actually
// used; this line is the configuration behind it.
func describeCongestionReadiness(local common.CongestionHostInfo, probe *common.FastOpenProbe) string {
	server := "server not probed"
	switch {
	case probe == nil:
	case probe.LegacyServer:
		server = "server unknown (older netsplain server)"
	case probe.Server != nil && probe.Server.Congestion != nil:
		server = "server " + hostCongestionLabel(*probe.Server.Congestion)
	case probe.Server != nil:
		server = "server unknown (it predates congestion reporting)"
	case !probe.Reachable:
		server = "server unknown (probe failed)"
	}
	return "client " + hostCongestionLabel(local) + "; " + server
}

// hostCongestionLabel renders one host's configuration, "cubic (host
// default; available reno cubic)", with the "?" of the result cells when
// the default is an inference.
func hostCongestionLabel(h common.CongestionHostInfo) string {
	alg := h.Default
	switch {
	case alg == "":
		alg = "unknown"

	case h.Source == common.CCSourceInferred:
		alg += "?"
	}
	var parts []string
	switch h.Source {
	case common.CCSourceSystemDefault:
		parts = append(parts, "host default")
	case common.CCSourceInferred:
		parts = append(parts, "inferred: "+h.Detail)
	default:
		if h.Detail != "" {
			parts = append(parts, h.Detail)
		}
	}
	if len(h.Available) > 0 {
		parts = append(parts, "available "+strings.Join(h.Available, " "))
	}
	if len(parts) == 0 {
		return alg
	}
	return alg + " (" + strings.Join(parts, "; ") + ")"
}

// noteFastOpenStall flags, right after a TCP/TLS test, streams whose TCP
// Fast Open upload stalled after the handshake, so the operator watching
// the run knows why the figure is low before the summary explains it.
func noteFastOpenStall(result *common.TestResult) {
	if result.FastOpenStalledStreams == 0 {
		return
	}
	fmt.Printf("  ! TCP Fast Open: %d of %d streams stalled after the handshake\n",
		result.FastOpenStalledStreams, result.FastOpenStreams)
}
