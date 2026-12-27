// Package api exposes measurement controls through HTTP endpoints.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iqhive/iqlog"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
	"github.com/iqhive/netsplain/pkg/trend"
	"github.com/iqhive/netsplain/pkg/version"
)

// API handles HTTP measurement requests.
type API struct {
	mu          sync.Mutex
	server      *server.Server
	client      *client.Client
	authManager *auth.AuthManager
	// testSlot admits one measurement at a time: two tests sharing the NIC,
	// CPU and bottleneck queue silently corrupt each other's results.
	testSlot chan struct{}

	// Scheduled testing (see schedule.go): trendStore is nil until
	// SetTrendStore is called, which also loads and restarts any jobs
	// persisted at jobsFilePath from a previous run.
	scheduleMu   sync.Mutex
	jobs         map[string]*scheduledJob
	trendStore   trend.Store
	jobsFilePath string

	// Anomaly alerting (see schedule.go): disabled (anomalyAlert false)
	// until SetAlertDefaults is called. defaultWebhook/defaultThreshold are
	// the fallback a job uses when it does not set its own.
	anomalyAlert     bool
	defaultWebhook   string
	defaultThreshold float64

	// httpServer is the listener StartHTTPServer runs, kept so
	// StopHTTPServer can shut it down; httpStopped makes a StartHTTPServer
	// that loses the race with StopHTTPServer return instead of serving.
	httpMu      sync.Mutex
	httpServer  *http.Server
	httpStopped bool
}

// NewAPI constructs the HTTP measurement interface.
func NewAPI(authManager *auth.AuthManager) *API {
	return &API{authManager: authManager, testSlot: make(chan struct{}, 1)}
}

// AdoptServer hands the API the measurement server the process is already
// running, so /api/server/stop and /api/server/start act on it instead of
// reporting "no server running" while it serves (or fighting it for ports).
func (a *API) AdoptServer(s *server.Server) {
	a.mu.Lock()
	a.server = s
	a.mu.Unlock()
}

// maxRequestBodyBytes bounds every JSON request body: test parameters are a
// few hundred bytes, so anything larger is a mistake or an attack.
const maxRequestBodyBytes = 1 << 20

// maxAPIPayloadSize bounds caller-supplied payload sizes; the built-in
// large payload is 10 MiB.
const maxAPIPayloadSize = 64 << 20

// decodeJSONBody decodes the request body into dst, refusing bodies larger
// than maxRequestBodyBytes. Object keys are normalised to accept both
// hyphenated and underscored spellings.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	var raw map[string]json.RawMessage
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&raw); err != nil {
		return err
	}
	if raw == nil {
		return fmt.Errorf("request body must be a JSON object")
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err != nil {
			return err
		}
		return fmt.Errorf("request body must contain a single JSON object")
	}
	normalized := make(map[string]json.RawMessage, len(raw))
	for k, v := range raw {
		key := strings.ReplaceAll(k, "-", "_")
		if _, exists := normalized[key]; exists {
			return fmt.Errorf("duplicate parameter %q after normalizing aliases", key)
		}
		normalized[key] = v
	}
	buf, err := json.Marshal(normalized)
	if err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

// writeJSON sends v as a JSON response with the given status. Marshalling
// first means an encoding failure becomes a 500 instead of a committed 200
// with a truncated body, and the content type is set (net/http sniffed the
// unlabelled bodies as text/plain).
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	body, err := json.Marshal(v)
	if err != nil {
		iqlog.Errorf("Error encoding response: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		iqlog.Errorf("Error writing response: %v", err)
	}
}

// validateTestLimits rejects durations and payload sizes the server or the
// client would refuse (or that would exhaust memory) before a test starts.
func validateTestLimits(duration, payloadSize int) error {
	if duration < 0 || duration > common.MaxTestDurationSeconds {
		return fmt.Errorf("duration must be between 0 and %d seconds", common.MaxTestDurationSeconds)
	}
	if payloadSize < 0 || payloadSize > maxAPIPayloadSize {
		return fmt.Errorf("payload size must be between 0 and %d bytes", maxAPIPayloadSize)
	}
	return nil
}

// acquireTestSlot admits the request to run a test, or answers 409 when
// another test is in progress. The returned release must be called when the
// test has finished.
func (a *API) acquireTestSlot(w http.ResponseWriter) (release func(), ok bool) {
	release, ok = a.tryAcquireTestSlot()
	if !ok {
		http.Error(w, "another test is already running; retry when it has finished", http.StatusConflict)
	}
	return release, ok
}

// tryAcquireTestSlot is acquireTestSlot without the HTTP response, for a
// caller that isn't handling a request, such as a scheduled job: it must
// skip its run rather than block or corrupt a foreground test's
// measurement by sharing the NIC and CPU with it.
func (a *API) tryAcquireTestSlot() (release func(), ok bool) {
	select {
	case a.testSlot <- struct{}{}:
		return func() { <-a.testSlot }, true
	default:
		return nil, false
	}
}

// StartServer starts the managed measurement server. useTLS opens the TLS
// listener on a best-effort basis (as server.NewServer's argument means);
// see startServer for making it required.
func (a *API) StartServer(ctx context.Context, address string, tcpPort int, tlsPort int, udpPort int, quicPort int, verbose bool, useTLS bool, tlsCertFile, tlsKeyFile string) error {
	return a.startServer(address, tcpPort, tlsPort, udpPort, quicPort, verbose, useTLS, false, tlsCertFile, tlsKeyFile, nil)
}

// startServer is StartServer with the TLS listener's two settings apart:
// tlsListener opens it, and tlsRequired makes a failure to open it fail
// the start (the API's explicit use_tls, the CLI's --use-tls) instead of
// leaving the server running without TLS. mpquic, when not nil, also opens
// the MP-QUIC listener (best effort, like the CLI's --mp-quic).
func (a *API) startServer(address string, tcpPort, tlsPort, udpPort, quicPort int, verbose, tlsListener, tlsRequired bool, tlsCertFile, tlsKeyFile string, mpquic *common.MPQUICOptions) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.server != nil {
		return fmt.Errorf("server already running")
	}

	srv := server.NewServer(address, tcpPort, tlsPort, udpPort, quicPort, verbose, tlsListener || tlsRequired, tlsCertFile, tlsKeyFile)
	srv.SetTLSRequired(tlsRequired)
	srv.SetMPQUIC(mpquic)
	if err := srv.Start(); err != nil {
		return err
	}
	a.server = srv
	return nil
}

// serverTLSSettings decides /api/server/start's TLS listener from the
// request's optional use_tls and tls_listener: the listener is on unless
// the request turns it off (tls_listener, else use_tls, else on), and an
// explicit use_tls:true makes it required, which also opens it, as
// --use-tls does on the command line.
func serverTLSSettings(useTLS, tlsListener *bool) (listen, required bool) {
	listen = true
	if useTLS != nil {
		listen = *useTLS
	}
	if tlsListener != nil {
		listen = *tlsListener
	}
	required = useTLS != nil && *useTLS
	return listen || required, required
}

// serverPorts reports the ports the managed server is bound to, or nil.
func (a *API) serverPorts() map[string]interface{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.server == nil {
		return nil
	}
	ports := map[string]interface{}{
		"tcp_port":  a.server.GetTCPPort(),
		"udp_port":  a.server.GetUDPPort(),
		"quic_port": a.server.GetQUICPort(),
	}

	if a.server.TLSListening() {
		ports["tls_port"] = a.server.GetTLSPort()
	}

	if a.server.MPQUICListening() {
		ports["mp_quic_port"] = a.server.GetMPQUICPort()
	}
	return ports
}

// StopServer stops the measurement server managed by this API. It returns an error if none is running.
func (a *API) StopServer() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.server == nil {
		return fmt.Errorf("no server running")
	}

	err := a.server.Stop()
	a.server = nil
	return err
}

// setClient replaces the shared client used by test handlers and returns it.
// Concurrent API requests would otherwise race on c.
func (a *API) setClient(c *client.Client) *client.Client {
	a.mu.Lock()
	a.client = c
	a.mu.Unlock()
	return c
}

// RunTCPTest runs one TCP throughput test. oneWay skips the download leg;
// the client here is built without a config, so this argument is the only
// thing that decides between a bidirectional (default) and upload-only run.
// noFastOpen likewise is the only way to keep the streams off TCP Fast
// Open, which the plain TCP and TLS tests dial with by default.
func (a *API) RunTCPTest(ctx context.Context, serverAddr string, serverTCPPort int, serverTLSPort int, size common.TestSize, payloadSize int, parallel int, duration int, bufferSize int, verbose bool, useTLS bool, useIPv6 bool, minAutoRunSeconds int, maxTimeToPlateauSeconds int, runAfterPlateauSeconds int, oneWay bool, noFastOpen bool) (*common.TestResult, error) {
	_, result, err := a.runTCPTest(ctx, serverAddr, serverTCPPort, serverTLSPort, size, payloadSize, parallel, duration, bufferSize, verbose, useTLS, useIPv6, minAutoRunSeconds, maxTimeToPlateauSeconds, runAfterPlateauSeconds, oneWay, noFastOpen)
	return result, err
}

// runTCPTest is RunTCPTest that also returns the client it ran on, for a
// caller (a scheduled job) that investigates the result with the same
// client and its cached TCP Fast Open probe.
func (a *API) runTCPTest(ctx context.Context, serverAddr string, serverTCPPort int, serverTLSPort int, size common.TestSize, payloadSize int, parallel int, duration int, bufferSize int, verbose bool, useTLS bool, useIPv6 bool, minAutoRunSeconds int, maxTimeToPlateauSeconds int, runAfterPlateauSeconds int, oneWay bool, noFastOpen bool) (*client.Client, *common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, serverTLSPort, 0, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	c.SetContext(ctx)
	result, err := c.RunTCPTestWithProgress(common.TCPTestParams{
		Size:                    size,
		PayloadSize:             payloadSize,
		Parallel:                parallel,
		Duration:                duration,
		BufferSize:              bufferSize,
		UseTLS:                  useTLS,
		MinAutoRunSeconds:       minAutoRunSeconds,
		MaxTimeToPlateauSeconds: maxTimeToPlateauSeconds,
		RunAfterPlateauSeconds:  runAfterPlateauSeconds,
		OneWay:                  oneWay,
		NoFastOpen:              noFastOpen,
	}, nil, nil)
	return c, result, err
}

// RunUDPTest runs one UDP throughput test; oneWay as for RunTCPTest.
func (a *API) RunUDPTest(ctx context.Context, serverAddr string, serverUDPPort int, size common.TestSize, payloadSize int, duration int, bandwidth int, verbose bool, useTLS bool, useIPv6 bool, minAutoRunSeconds int, maxTimeToPlateauSeconds int, runAfterPlateauSeconds int, oneWay bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, 0, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	c.SetContext(ctx)
	return c.RunUDPTestWithProgress(common.UDPTestParams{
		Size:                    size,
		PayloadSize:             payloadSize,
		Duration:                duration,
		Bandwidth:               bandwidth,
		MinAutoRunSeconds:       minAutoRunSeconds,
		MaxTimeToPlateauSeconds: maxTimeToPlateauSeconds,
		RunAfterPlateauSeconds:  runAfterPlateauSeconds,
		OneWay:                  oneWay,
	}, nil, nil)
}

// DiscoverMTU probes the path to the server over UDP and returns the discovered MTU in bytes.
func (a *API) DiscoverMTU(ctx context.Context, serverAddr string, serverUDPPort int, verbose bool, useTLS bool, useIPv6 bool) (int, error) {
	c := a.setClient(client.NewClient(serverAddr, 0, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	c.SetContext(ctx)
	return c.DiscoverMTUWithProgress(nil)
}

// RunTCPFastOpenMTUTest runs TCP Fast Open measurements with a range of MTU sizes.
func (a *API) RunTCPFastOpenMTUTest(ctx context.Context, serverAddr string, serverTCPPort int, size common.TestSize, payloadSize int, parallel int, duration int, bufferSize int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, 0, 0, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	c.SetContext(ctx)
	return c.RunTCPFastOpenMTUTest(common.TCPTestParams{
		Size:        size,
		PayloadSize: payloadSize,
		Parallel:    parallel,
		Duration:    duration,
		BufferSize:  bufferSize,
		UseFastOpen: true,
		MTUHint:     0,
	})
}

// RunDNSTest queries the specified DNS server for the requested record and measures lookup times.
func (a *API) RunDNSTest(ctx context.Context, dnsServer string, dnsPort int, queries int, serial int, parallel int, recordType string, recordName string, verbose bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient("", 0, 0, 0, 0, dnsPort, dnsServer, verbose, false, false, false, true, nil))
	c.SetContext(ctx)
	return c.RunDNSTestWithProgress(common.DNSTestParams{
		Queries:    queries,
		Serial:     serial,
		Parallel:   parallel,
		RecordType: recordType,
		RecordName: recordName,
	}, nil)
}

// RunHTTPTest sends the requested HTTP method to the supplied URL and measures the responses.
func (a *API) RunHTTPTest(ctx context.Context, url string, method string, payload string, payloadFile string, queries int, serial int, parallel int, verbose bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient("", 0, 0, 0, 0, 53, "8.8.8.8", verbose, false, false, false, true, nil))
	c.SetContext(ctx)
	return c.RunHTTPTestWithProgress(common.HTTPTestParams{
		Method:      method,
		URL:         url,
		Payload:     payload,
		PayloadFile: payloadFile,
		Queries:     queries,
		Serial:      serial,
		Parallel:    parallel,
	}, nil)
}

// RunQoSTest sends marked traffic to the UDP listener to measure how the path treats DSCP.
func (a *API) RunQoSTest(ctx context.Context, serverAddr string, serverUDPPort int, mode string, dscp int, duration int, bandwidth int, numDSCPPackets int, allDSCP bool, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, 0, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	c.SetContext(ctx)
	return c.RunQoSTestWithProgress(common.QoSTestParams{
		Mode:           mode,
		DSCP:           dscp,
		Duration:       duration,
		Bandwidth:      bandwidth,
		NumDSCPPackets: numDSCPPackets,
		AllDSCP:        allDSCP,
	}, nil)
}

// RunBufferbloatTest measures the change in probe latency when traffic loads the path.
func (a *API) RunBufferbloatTest(ctx context.Context, serverAddr string, serverTCPPort int, serverTLSPort int, serverUDPPort int, serverQUICPort int, duration int, probeHz int, bandwidth int, packetSize int, protoLoad string, protoTest string, enablePCAP bool, uplink bool, downlink bool, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, serverTLSPort, serverUDPPort, serverQUICPort, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	c.SetContext(ctx)
	return c.RunBufferbloatTestWithProgress(common.BufferbloatTestParams{
		Duration:        duration,
		BaselineProbeHz: probeHz,
		LoadBandwidth:   bandwidth,
		LoadPacketSize:  packetSize,
		ProtoTest:       protoTest,
		ProtoLoad:       protoLoad,
		EnablePCAP:      enablePCAP,
		Uplink:          uplink,
		Downlink:        downlink,
	}, nil)
}

// RunFullTest runs the selected test families back to back. Individual tests
// that fail are left out of the summary; if none of them produced a result
// the error explains why each one failed. oneWay applies to every TCP and
// UDP test in the run (each is bidirectional by default, so wall time is
// about twice duration per test). noFastOpen keeps the plain TCP streams
// off TCP Fast Open (the dedicated Fast Open families still use it).
// investigate, when not off, runs the investigations for each tested
// address after its tests (auto: only for a detected problem; all: every
// mode) and fills the summary's Problems and Investigations.
func (a *API) RunFullTest(ctx context.Context, serverAddr string, serverTCPPort int, serverTLSPort int, serverUDPPort int, serverQUICPort int, serverDNSPort int, runTCP bool, runUDP bool, runMTU bool, parallel int, duration int, tcpBufferSize int, udpBandwidth int, verbose bool, useTLS bool, useIPv6 bool, oneWay bool, noFastOpen bool, investigate common.InvestigateMode) (*common.TestSummary, error) {
	if !runTCP && !runUDP && !runMTU {
		return nil, fmt.Errorf("no tests selected")
	}

	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, serverTLSPort, serverUDPPort, serverQUICPort, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	c.SetContext(ctx)

	summary := &common.TestSummary{
		NetsplainVersion: version.Version(),
		ServerAddress:    serverAddr,
		ServerTCPPort:    serverTCPPort,
		ServerTLSPort:    serverTLSPort,
		ServerUDPPort:    serverUDPPort,
		ServerQUICPort:   serverQUICPort,
		ServerDNSPort:    serverDNSPort,
		StartTime:        time.Now(),
	}

	var errs []error
	record := func(name string, result *common.TestResult, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			return
		}
		if result != nil {
			summary.Results = append(summary.Results, *result)
		}
	}

	var mtuHint int

	if runMTU {
		mtuStart := time.Now()
		mtu, err := c.DiscoverMTU()
		switch {
		case err != nil:
			record("mtu discovery", nil, err)

		default:
			mtuEnd := time.Now()
			record("mtu discovery", &common.TestResult{
				Type:      common.MTUTest,
				StartTime: mtuStart,
				EndTime:   mtuEnd,
				Duration:  mtuEnd.Sub(mtuStart).Seconds(),
				MTU:       mtu,
			}, nil)
			mtuHint = mtu
		}
	}

	sizes := []common.TestSize{common.SmallTest, common.MediumTest, common.LargeTest}

	if runTCP {
		for _, size := range sizes {
			result, err := c.RunTCPTest(common.TCPTestParams{
				Size:       size,
				Parallel:   parallel,
				Duration:   duration,
				BufferSize: tcpBufferSize,
				OneWay:     oneWay,
				NoFastOpen: noFastOpen,
			})
			record(fmt.Sprintf("tcp %v", size), result, err)
			if err == nil && result != nil && result.MTUHint > 0 {
				mtuHint = result.MTUHint
			}
		}

		for _, size := range sizes {
			fastOpenResult, err := c.RunTCPTest(common.TCPTestParams{
				Size:        size,
				Parallel:    parallel,
				Duration:    duration,
				BufferSize:  tcpBufferSize,
				UseFastOpen: true,
				MTUHint:     mtuHint,
				OneWay:      oneWay,
			})
			if err == nil && fastOpenResult != nil {
				fastOpenResult.SetType(common.TCPFastOpenTest)
			}
			record(fmt.Sprintf("tcp fast open %v", size), fastOpenResult, err)
		}

		for _, size := range sizes {
			tlsFastOpenResult, err := c.RunTCPTest(common.TCPTestParams{
				Size:        size,
				Parallel:    parallel,
				Duration:    duration,
				BufferSize:  tcpBufferSize,
				UseFastOpen: true,
				MTUHint:     mtuHint,
				UseTLS:      true,
				OneWay:      oneWay,
			})
			if err == nil && tlsFastOpenResult != nil {
				tlsFastOpenResult.SetType(common.TLSFastOpenTest)
			}
			record(fmt.Sprintf("tls fast open %v", size), tlsFastOpenResult, err)
		}
	}

	if runUDP {
		for _, size := range sizes {
			payload := 0
			if size == common.LargeTest {
				payload = 1400
			}
			result, err := c.RunUDPTest(common.UDPTestParams{
				Size:        size,
				PayloadSize: payload,
				Duration:    duration,
				Bandwidth:   udpBandwidth,
				OneWay:      oneWay,
			})
			record(fmt.Sprintf("udp %v", size), result, err)
		}
	}

	if len(summary.Results) == 0 {
		return nil, fmt.Errorf("no test produced a result: %w", errors.Join(errs...))
	}
	if investigate != common.InvestigateOff {
		for _, group := range resultsByAddress(serverAddr, summary.Results) {
			problems, investigations := c.RunInvestigations(ctx, client.InvestigationOptions{
				Mode:    investigate,
				Address: group.address,
				Results: group.results,
			})
			summary.Problems = append(summary.Problems, problems...)
			summary.Investigations = append(summary.Investigations, investigations...)
		}
	}
	summary.EndTime = time.Now()
	return summary, nil
}

// RunInvestigation runs the investigations against one server without a
// test run first: it probes the server's TCP Fast Open readiness (the
// probe the CLI runs at startup, which the detectors and the TFO
// investigation read from the client's cache), then runs modes (every
// registered mode when empty) under mode (auto: only what the probe's
// problems call for; all: every mode) within budget.
func (a *API) RunInvestigation(ctx context.Context, serverAddr string, serverTCPPort, serverTLSPort, serverUDPPort int, mode common.InvestigateMode, modes []string, budget time.Duration, verbose, useIPv6 bool) ([]common.DetectedProblem, []common.TestResult) {
	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, serverTLSPort, serverUDPPort, 0, 53, "8.8.8.8", verbose, false, useIPv6, false, true, nil))
	c.SetContext(ctx)
	c.FastOpenReadiness(ctx, serverAddr)
	return c.RunInvestigations(ctx, client.InvestigationOptions{
		Mode:    mode,
		Address: serverAddr,
		Modes:   modes,
		Budget:  budget,
	})
}

// Budget bounds for /api/investigate, in seconds. The default matches the
// CLI's per-address budget; the cap keeps one request from holding the
// test slot (and sending probe traffic) for longer than ten minutes.
const (
	defaultInvestigateBudgetSeconds = int(client.DefaultInvestigationBudget / time.Second)
	maxInvestigateBudgetSeconds     = 600
)

// handleInvestigate handles POST /api/investigate: run the investigation
// modes against a server on request, without a test run. The body names
// the server, optionally the modes (default: all registered), the mode
// ("all", the default, forces every selected mode; "auto" runs only what a
// detected problem calls for) and budget_seconds (default 120, max 600).
// It answers {"problems": [...], "investigations": [...]}.
func (a *API) handleInvestigate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var params struct {
		ServerAddr    string   `json:"server_addr"`
		ServerTCPPort int      `json:"server_tcp_port"`
		ServerTLSPort int      `json:"server_tls_port"`
		ServerUDPPort int      `json:"server_udp_port"`
		Modes         []string `json:"modes"`
		Mode          string   `json:"mode"`
		BudgetSeconds int      `json:"budget_seconds"`
		Verbose       bool     `json:"verbose"`
		UseIPv6       bool     `json:"use_ipv6"`
	}
	if err := decodeJSONBody(w, r, &params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if params.ServerAddr == "" {
		http.Error(w, "server_addr is required", http.StatusBadRequest)
		return
	}

	if params.ServerTCPPort < 1 || params.ServerTCPPort > 65535 {
		http.Error(w, "server_tcp_port must be between 1 and 65535", http.StatusBadRequest)
		return
	}
	for name, port := range map[string]int{"server_tls_port": params.ServerTLSPort, "server_udp_port": params.ServerUDPPort} {
		if port < 0 || port > 65535 {
			http.Error(w, name+" must be between 0 and 65535", http.StatusBadRequest)
			return
		}
	}
	if params.Mode == "" {
		params.Mode = string(common.InvestigateAll)
	}
	mode, err := common.ParseInvestigateMode(params.Mode)
	if err != nil || mode == common.InvestigateOff {
		http.Error(w, `mode must be "auto" or "all"`, http.StatusBadRequest)
		return
	}
	known := client.InvestigationModeNames()
	for _, m := range params.Modes {
		if !slices.Contains(known, m) {
			http.Error(w, fmt.Sprintf("unknown investigation mode %q (known: %s)", m, strings.Join(known, ", ")), http.StatusBadRequest)
			return
		}
	}
	if params.BudgetSeconds == 0 {
		params.BudgetSeconds = defaultInvestigateBudgetSeconds
	}
	if params.BudgetSeconds < 0 || params.BudgetSeconds > maxInvestigateBudgetSeconds {
		http.Error(w, fmt.Sprintf("budget_seconds must be between 1 and %d", maxInvestigateBudgetSeconds), http.StatusBadRequest)
		return
	}
	release, ok := a.acquireTestSlot(w)
	if !ok {
		return
	}
	defer release()

	problems, investigations := a.RunInvestigation(r.Context(), params.ServerAddr, params.ServerTCPPort, params.ServerTLSPort, params.ServerUDPPort,
		mode, params.Modes, time.Duration(params.BudgetSeconds)*time.Second, params.Verbose, params.UseIPv6)

	if problems == nil {
		problems = []common.DetectedProblem{}
	}
	if investigations == nil {
		investigations = []common.TestResult{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"problems": problems, "investigations": investigations})
}

// addressResults is one tested address's share of a run's results.
type addressResults struct {
	address string
	results []common.TestResult
}

// resultsByAddress groups results by the server address each was measured
// against, in first-seen order: the investigations run once per address,
// against that address's results only. A result without an address (MTU
// discovery describes the run, not one family) joins every group; when no
// result carries an address there is one group, for fallback (the address
// the run was asked to test). Filing address-less results under fallback
// as a group of their own would investigate a hostname a second time
// alongside the IPs it resolved to.
func resultsByAddress(fallback string, results []common.TestResult) []addressResults {
	var groups []addressResults
	var shared []common.TestResult
	index := make(map[string]int)
	for _, r := range results {
		if r.Address == "" {
			shared = append(shared, r)
			continue
		}
		i, ok := index[r.Address]
		if !ok {
			i = len(groups)
			index[r.Address] = i
			groups = append(groups, addressResults{address: r.Address})
		}
		groups[i].results = append(groups[i].results, r)
	}
	if len(groups) == 0 {
		return []addressResults{{address: fallback, results: shared}}
	}
	for i := range groups {
		groups[i].results = append(groups[i].results, shared...)
	}
	return groups
}

// HTTPHandler returns the handler for server control and measurement requests. It can be mounted on an existing HTTP server.
func (a *API) HTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/api/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, version.Get())
	})

	mux.HandleFunc("/api/server/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			Address  string `json:"address"`
			TCPPort  int    `json:"tcp_port"`
			TLSPort  int    `json:"tls_port"`
			UDPPort  int    `json:"udp_port"`
			QUICPort int    `json:"quic_port"`
			Verbose  bool   `json:"verbose"`
			// UseTLS and TLSListener are pointers so "omitted" differs from
			// false: the TLS listener is on unless a request turns it off
			// (an existing caller sending use_tls:false keeps getting no
			// TLS), and an explicit use_tls:true makes it required.
			UseTLS      *bool  `json:"use_tls"`
			TLSListener *bool  `json:"tls_listener"`
			TLSCertFile string `json:"tls_cert_file"`
			TLSKeyFile  string `json:"tls_key_file"`
			// MPQUIC, when present, also opens the MP-QUIC listener:
			// {"port": 5203, "scheduler": "round-robin", "max_paths": 4};
			// port 0 binds an ephemeral port, like the other ports here.
			MPQUIC *serverMPQUICParams `json:"mp_quic"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mpquic, err := params.MPQUIC.options(params.UDPPort, params.QUICPort)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		listenTLS, requireTLS := serverTLSSettings(params.UseTLS, params.TLSListener)
		if err := a.startServer(params.Address, params.TCPPort, params.TLSPort, params.UDPPort, params.QUICPort, params.Verbose, listenTLS, requireTLS, params.TLSCertFile, params.TLSKeyFile, mpquic); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		response := map[string]interface{}{"status": "server started"}
		for k, v := range a.serverPorts() {
			response[k] = v
		}
		writeJSON(w, http.StatusOK, response)
	})

	mux.HandleFunc("/api/server/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if err := a.StopServer(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, map[string]string{"status": "server stopped"})
	})

	mux.HandleFunc("/api/test/tcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string          `json:"server_addr"`
			ServerTCPPort  int             `json:"server_tcp_port"`
			ServerTLSPort  int             `json:"server_tls_port"`
			ServerUDPPort  int             `json:"server_udp_port"`
			ServerQUICPort int             `json:"server_quic_port"`
			Size           common.TestSize `json:"size"`
			PayloadSize    int             `json:"payload_size"`
			Parallel       int             `json:"parallel"`
			Duration       int             `json:"duration"`
			BufferSize     int             `json:"buffer_size"`
			Verbose        bool            `json:"verbose"`
			UseTLS         bool            `json:"use_tls"`
			UseIPv6        bool            `json:"use_ipv6"`

			// Auto mode tunables: see common.TCPTestParams for what each one
			// does. All three default to 0 (off) when omitted.
			MinAutoRunSeconds       int `json:"min_auto_run_seconds"`
			MaxTimeToPlateauSeconds int `json:"max_time_to_plateau_seconds"`
			RunAfterPlateauSeconds  int `json:"run_after_plateau_seconds"`

			// OneWay runs upload-only; omitted (false) measures both
			// directions and nests the download leg under "download".
			OneWay bool `json:"one_way"`
			// NoFastOpen keeps the streams off TCP Fast Open; omitted
			// (false) dials with TFO where this host supports it.
			NoFastOpen bool `json:"no_fast_open"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, params.PayloadSize); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		result, err := a.RunTCPTest(
			r.Context(),
			params.ServerAddr,
			params.ServerTCPPort,
			params.ServerTLSPort,
			params.Size,
			params.PayloadSize,
			params.Parallel,
			params.Duration,
			params.BufferSize,
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
			params.MinAutoRunSeconds,
			params.MaxTimeToPlateauSeconds,
			params.RunAfterPlateauSeconds,
			params.OneWay,
			params.NoFastOpen,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/udp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string          `json:"server_addr"`
			ServerTCPPort  int             `json:"server_tcp_port"`
			ServerTLSPort  int             `json:"server_tls_port"`
			ServerUDPPort  int             `json:"server_udp_port"`
			ServerQUICPort int             `json:"server_quic_port"`
			Size           common.TestSize `json:"size"`
			PayloadSize    int             `json:"payload_size"`
			Duration       int             `json:"duration"`
			Bandwidth      int             `json:"bandwidth"`
			Verbose        bool            `json:"verbose"`
			UseTLS         bool            `json:"use_tls"`
			UseIPv6        bool            `json:"use_ipv6"`

			// Auto mode tunables: see common.UDPTestParams for what each one
			// does. All three default to 0 (off) when omitted.
			MinAutoRunSeconds       int `json:"min_auto_run_seconds"`
			MaxTimeToPlateauSeconds int `json:"max_time_to_plateau_seconds"`
			RunAfterPlateauSeconds  int `json:"run_after_plateau_seconds"`

			// OneWay runs upload-only; omitted (false) measures both
			// directions and nests the download leg under "download".
			OneWay bool `json:"one_way"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, params.PayloadSize); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		result, err := a.RunUDPTest(
			r.Context(),
			params.ServerAddr,
			params.ServerUDPPort,
			params.Size,
			params.PayloadSize,
			params.Duration,
			params.Bandwidth,
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
			params.MinAutoRunSeconds,
			params.MaxTimeToPlateauSeconds,
			params.RunAfterPlateauSeconds,
			params.OneWay,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/quic", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string          `json:"server_addr"`
			ServerQUICPort int             `json:"server_quic_port"`
			Size           common.TestSize `json:"size"`
			Duration       int             `json:"duration"`
			Verbose        bool            `json:"verbose"`
			UseTLS         bool            `json:"use_tls"`
			UseIPv6        bool            `json:"use_ipv6"`
			OneWay         bool            `json:"one_way"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, 0); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		c := a.setClient(client.NewClient(params.ServerAddr, 0, 0, 0, params.ServerQUICPort, 53, "8.8.8.8", params.Verbose, params.UseTLS, params.UseIPv6, false, true, nil))
		c.SetContext(r.Context())
		result, err := c.RunQUICTest(common.QUICTestParams{
			Size:     params.Size,
			Duration: params.Duration,
			OneWay:   params.OneWay,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/mp_quic", a.handleMPQUICTest)

	mux.HandleFunc("/api/test/mtu", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr string `json:"server_addr"`
			ServerPort int    `json:"server_port"`
			Verbose    bool   `json:"verbose"`
			UseTLS     bool   `json:"use_tls"`
			UseIPv6    bool   `json:"use_ipv6"`
			MTUHint    int    `json:"mtu_hint"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		mtu, err := a.DiscoverMTU(
			r.Context(),
			params.ServerAddr,
			params.ServerPort,
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, map[string]int{"mtu": mtu, "mtu-hint": params.MTUHint})
	})

	mux.HandleFunc("/api/test/tcp_fastopen", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr    string          `json:"server_addr"`
			ServerTCPPort int             `json:"server_tcp_port"`
			ServerTLSPort int             `json:"server_tls_port"`
			Size          common.TestSize `json:"size"`
			Parallel      int             `json:"parallel"`
			Duration      int             `json:"duration"`
			BufferSize    int             `json:"buffer_size"`
			Verbose       bool            `json:"verbose"`
			UseTLS        bool            `json:"use_tls"`
			UseIPv6       bool            `json:"use_ipv6"`
			MTUHint       int             `json:"mtu_hint"`
			OneWay        bool            `json:"one_way"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, 0); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		c := a.setClient(client.NewClient(params.ServerAddr, params.ServerTCPPort, params.ServerTLSPort, 0, 0, 53, "8.8.8.8", params.Verbose, params.UseTLS, params.UseIPv6, false, true, nil))
		c.SetContext(r.Context())
		result, err := c.RunTCPTest(common.TCPTestParams{
			Size:        params.Size,
			Parallel:    params.Parallel,
			Duration:    params.Duration,
			BufferSize:  params.BufferSize,
			UseFastOpen: true,
			MTUHint:     params.MTUHint,
			OneWay:      params.OneWay,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		result.SetType(common.TCPFastOpenTest)
		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/tls_fastopen", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr    string          `json:"server_addr"`
			ServerTCPPort int             `json:"server_tcp_port"`
			ServerTLSPort int             `json:"server_tls_port"`
			Size          common.TestSize `json:"size"`
			Parallel      int             `json:"parallel"`
			Duration      int             `json:"duration"`
			BufferSize    int             `json:"buffer_size"`
			Verbose       bool            `json:"verbose"`
			UseIPv6       bool            `json:"use_ipv6"`
			MTUHint       int             `json:"mtu_hint"`
			TLSVerifyCert bool            `json:"tls_verify_cert"`
			SessionResume bool            `json:"tls_session_resume"`
			OneWay        bool            `json:"one_way"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, 0); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		c := a.setClient(client.NewClient(params.ServerAddr, params.ServerTCPPort, params.ServerTLSPort, 0, 0, 53, "8.8.8.8", params.Verbose, true, params.UseIPv6, params.TLSVerifyCert, params.SessionResume, nil))
		c.SetContext(r.Context())
		result, err := c.RunTCPTest(common.TCPTestParams{
			Size:        params.Size,
			Parallel:    params.Parallel,
			Duration:    params.Duration,
			BufferSize:  params.BufferSize,
			UseFastOpen: true,
			MTUHint:     params.MTUHint,
			UseTLS:      true,
			OneWay:      params.OneWay,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		result.SetType(common.TLSFastOpenTest)
		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/tcp_fastopen_mtu", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr    string          `json:"server_addr"`
			ServerTCPPort int             `json:"server_tcp_port"`
			Size          common.TestSize `json:"size"`
			PayloadSize   int             `json:"payload_size"`
			Parallel      int             `json:"parallel"`
			Duration      int             `json:"duration"`
			BufferSize    int             `json:"buffer_size"`
			Verbose       bool            `json:"verbose"`
			UseTLS        bool            `json:"use_tls"`
			UseIPv6       bool            `json:"use_ipv6"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, params.PayloadSize); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		result, err := a.RunTCPFastOpenMTUTest(
			r.Context(),
			params.ServerAddr,
			params.ServerTCPPort,
			params.Size,
			params.PayloadSize,
			params.Parallel,
			params.Duration,
			params.BufferSize,
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/mss_clamp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr    string `json:"server_addr"`
			ServerTCPPort int    `json:"server_tcp_port"`
			ServerTLSPort int    `json:"server_tls_port"`
			OriginalMSS   int    `json:"original_mss"`
			MaxTTL        int    `json:"max_ttl"`
			Verbose       bool   `json:"verbose"`
			UseIPv6       bool   `json:"use_ipv6"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		if params.OriginalMSS == 0 {
			params.OriginalMSS = 1460
		}
		if params.MaxTTL == 0 {
			params.MaxTTL = 30
		}
		if params.OriginalMSS < 1 || params.OriginalMSS > 65535 {
			http.Error(w, "Invalid original_mss. Must be between 1 and 65535", http.StatusBadRequest)
			return
		}
		if params.MaxTTL < 1 || params.MaxTTL > 255 {
			http.Error(w, "Invalid max_ttl. Must be between 1 and 255", http.StatusBadRequest)
			return
		}

		c := a.setClient(client.NewClient(params.ServerAddr, params.ServerTCPPort, params.ServerTLSPort, 0, 0, 53, "8.8.8.8", params.Verbose, false, params.UseIPv6, false, true, nil))
		c.SetContext(r.Context())
		result, err := c.RunMSSClampTest(common.MSSClampTestParams{
			OriginalMSS: params.OriginalMSS,
			MaxTTL:      params.MaxTTL,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/dns", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			DNSServerIP   string `json:"dns_server_ip"`
			DNSServerPort int    `json:"dns_server_port"`
			Queries       int    `json:"queries"`
			Serial        int    `json:"serial"`
			Parallel      int    `json:"parallel"`
			RecordType    string `json:"record_type"`
			RecordName    string `json:"record_name"`
			Verbose       bool   `json:"verbose"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		result, err := a.RunDNSTest(
			r.Context(),
			params.DNSServerIP,
			params.DNSServerPort,
			params.Queries,
			params.Serial,
			params.Parallel,
			params.RecordType,
			params.RecordName,
			params.Verbose,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/http", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			URL         string `json:"url"`
			Method      string `json:"method"`
			Payload     string `json:"payload"`
			PayloadFile string `json:"payload_file"`
			Queries     int    `json:"queries"`
			Serial      int    `json:"serial"`
			Parallel    int    `json:"parallel"`
			Verbose     bool   `json:"verbose"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		if params.PayloadFile != "" {
			http.Error(w, "payload_file is not accepted over the API; supply the payload inline", http.StatusBadRequest)
			return
		}

		result, err := a.RunHTTPTest(
			r.Context(),
			params.URL,
			params.Method,
			params.Payload,
			"",
			params.Queries,
			params.Serial,
			params.Parallel,
			params.Verbose,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/qos", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string `json:"server_addr"`
			ServerUDPPort  int    `json:"server_udp_port"`
			Mode           string `json:"mode"`
			DSCP           int    `json:"dscp"`
			Duration       int    `json:"duration"`
			Bandwidth      int    `json:"bandwidth"`
			NumDSCPPackets int    `json:"num_dscp_packets"`
			AllDSCP        bool   `json:"all_dscp"` // absent -> false (Go zero value): use the standard PHB set
			Verbose        bool   `json:"verbose"`
			UseTLS         bool   `json:"use_tls"`
			UseIPv6        bool   `json:"use_ipv6"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, 0); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		if params.Mode == "" {
			params.Mode = "default"
		}
		if params.NumDSCPPackets <= 0 {
			params.NumDSCPPackets = 8
		}

		if params.Mode != "disabled" && params.Mode != "default" && params.Mode != "specific" && params.Mode != "full" {
			http.Error(w, "Invalid QoS mode. Must be one of: disabled, default, specific, full", http.StatusBadRequest)
			return
		}

		if params.Mode == "specific" && (params.DSCP < 0 || params.DSCP > 63) {
			http.Error(w, "Invalid DSCP value. Must be between 0 and 63 for specific mode", http.StatusBadRequest)
			return
		}

		result, err := a.RunQoSTest(
			r.Context(),
			params.ServerAddr,
			params.ServerUDPPort,
			params.Mode,
			params.DSCP,
			params.Duration,
			params.Bandwidth,
			params.NumDSCPPackets,
			params.AllDSCP,
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/bufferbloat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var params struct {
			ServerAddr     string `json:"server_addr"`
			ServerTCPPort  int    `json:"server_tcp_port"`
			ServerTLSPort  int    `json:"server_tls_port"`
			ServerUDPPort  int    `json:"server_udp_port"`
			ServerQUICPort int    `json:"server_quic_port"`
			Duration       int    `json:"duration"`
			ProbeHz        int    `json:"probe_hz"`
			Bandwidth      int    `json:"bandwidth"`
			PacketSize     int    `json:"packet_size"`
			Proto          string `json:"proto"`
			ProtoLoad      string `json:"proto_load"`
			ProtoTest      string `json:"proto_test"`
			EnablePCAP     bool   `json:"enable_pcap"`
			Uplink         bool   `json:"uplink"`
			Downlink       bool   `json:"downlink"`
			Verbose        bool   `json:"verbose"`
			UseTLS         bool   `json:"use_tls"`
			UseIPv6        bool   `json:"use_ipv6"`
		}
		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, 0); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()
		result, err := a.RunBufferbloatTest(
			r.Context(),
			params.ServerAddr,
			params.ServerTCPPort,
			params.ServerTLSPort,
			params.ServerUDPPort,
			params.ServerQUICPort,
			params.Duration,
			params.ProbeHz,
			params.Bandwidth,
			params.PacketSize,
			params.ProtoLoad,
			params.ProtoTest,
			params.EnablePCAP,
			params.Uplink,
			params.Downlink,
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
		)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, result)
	})

	mux.HandleFunc("/api/test/full", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string `json:"server_addr"`
			ServerTCPPort  int    `json:"server_tcp_port"`
			ServerTLSPort  int    `json:"server_tls_port"`
			ServerUDPPort  int    `json:"server_udp_port"`
			ServerQUICPort int    `json:"server_quic_port"`
			ServerDNSPort  int    `json:"server_dns_port"`
			RunTCP         bool   `json:"run_tcp"`
			RunUDP         bool   `json:"run_udp"`
			RunMTU         bool   `json:"run_mtu"`
			Parallel       int    `json:"parallel"`
			Duration       int    `json:"duration"`
			TCPBufferSize  int    `json:"tcp_buffer_size"`
			UDPBandwidth   int    `json:"udp_bandwidth"`
			Verbose        bool   `json:"verbose"`
			UseTLS         bool   `json:"use_tls"`
			UseIPv6        bool   `json:"use_ipv6"`
			OneWay         bool   `json:"one_way"`
			NoFastOpen     bool   `json:"no_fast_open"`
			// Investigate is off (default), auto or all; see RunFullTest.
			Investigate string `json:"investigate"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateTestLimits(params.Duration, 0); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		investigate, err := common.ParseInvestigateMode(params.Investigate)
		if err != nil {
			http.Error(w, fmt.Sprintf("investigate: %v", err), http.StatusBadRequest)
			return
		}
		release, ok := a.acquireTestSlot(w)
		if !ok {
			return
		}
		defer release()

		summary, err := a.RunFullTest(
			r.Context(),
			params.ServerAddr,
			params.ServerTCPPort,
			params.ServerTLSPort,
			params.ServerUDPPort,
			params.ServerQUICPort,
			params.ServerDNSPort,
			params.RunTCP,
			params.RunUDP,
			params.RunMTU,
			params.Parallel,
			params.Duration,
			params.TCPBufferSize,
			params.UDPBandwidth,
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
			params.OneWay,
			params.NoFastOpen,
			investigate,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		writeJSON(w, http.StatusOK, summary)
	})

	mux.HandleFunc("/api/investigate", a.handleInvestigate)

	mux.HandleFunc("/api/schedule/create", a.handleScheduleCreate)
	mux.HandleFunc("/api/schedule/list", a.handleScheduleList)
	mux.HandleFunc("/api/schedule/delete", a.handleScheduleDelete)
	mux.HandleFunc("/api/schedule/results", a.handleScheduleResults)
	mux.HandleFunc("/api/schedule/metrics", a.handleScheduleMetrics)

	mux.HandleFunc("/api/config", a.handleConfigManagement)
	mux.HandleFunc("/api/config/get", a.handleGetConfig)
	mux.HandleFunc("/api/config/set", a.handleSetConfig)

	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/api/admin/keys", a.handleKeyManagement)
	adminMux.HandleFunc("/api/admin/keys/generate", a.handleGenerateKey)
	adminMux.HandleFunc("/api/admin/keys/revoke", a.handleRevokeKey)
	adminMux.HandleFunc("/api/admin/audit", a.handleAuditLog)

	mux.Handle("/api/admin/", a.adminMiddleware(adminMux))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			mux.ServeHTTP(w, r)
			return
		}

		a.authMiddleware(mux).ServeHTTP(w, r)
	})
}

// Context keys shared by the auth and admin middlewares must be
// package-level: distinct locally-defined types are different keys even
// with the same string value.
type contextKey string

const (
	apiKeyContextKey    contextKey = "api_key"
	startTimeContextKey contextKey = "start_time"
)

func (a *API) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startTime := time.Now()
		clientIP := auth.GetClientIP(r)

		if !a.authManager.CheckRateLimit(clientIP) {
			a.logAuditEvent(r, http.StatusTooManyRequests, time.Since(startTime), "", "", "Rate limit exceeded")
			http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		apiKey := r.Header.Get("X-API-Key")
		if apiKey == "" {
			a.logAuditEvent(r, http.StatusUnauthorized, time.Since(startTime), "", "", "Missing API key")
			http.Error(w, "Unauthorized: Missing API key. Please provide your API key in the X-API-Key header", http.StatusUnauthorized)
			return
		}

		keyInfo, valid := a.authManager.ValidateKey(apiKey)
		if !valid {
			a.logAuditEvent(r, http.StatusUnauthorized, time.Since(startTime), apiKey, "", "Invalid API key")
			http.Error(w, "Unauthorized: Invalid API key", http.StatusUnauthorized)
			return
		}

		r = r.WithContext(context.WithValue(r.Context(), apiKeyContextKey, keyInfo))
		r = r.WithContext(context.WithValue(r.Context(), startTimeContextKey, startTime))

		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recorder, r)
		a.logAuditEvent(r, recorder.status, time.Since(startTime), keyInfo.Key, string(keyInfo.Role), "")
	})
}

// statusRecorder captures the status code a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (a *API) adminMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyInfo, _ := r.Context().Value(apiKeyContextKey).(*auth.APIKey)
		startTime := time.Now()
		if startVal, ok := r.Context().Value(startTimeContextKey).(time.Time); ok {
			startTime = startVal
		}
		if keyInfo == nil || keyInfo.Role != auth.RoleAdmin {
			_ = startTime
			http.Error(w, "Admin access required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) logAuditEvent(r *http.Request, statusCode int, duration time.Duration, apiKey string, role string, errorMsg string) {
	event := auth.AuditEvent{
		Timestamp:  time.Now(),
		ClientIP:   auth.GetClientIP(r),
		APIKey:     auth.KeyFingerprint(apiKey),
		Role:       role,
		Method:     r.Method,
		Path:       r.URL.Path,
		StatusCode: statusCode,
		UserAgent:  r.Header.Get("User-Agent"),
		Duration:   duration.String(),
	}

	if errorMsg != "" {
		event.Error = errorMsg
	}

	a.authManager.LogAudit(event)
}

// StartHTTPServer serves the API on l, which it closes, and blocks until the
// HTTP server stops or fails. The caller listens, so it knows that the
// address was free before it goes on.
func (a *API) StartHTTPServer(l net.Listener) error {
	defer l.Close()
	if a.authManager == nil {
		return fmt.Errorf("authentication manager not configured. Please set API authentication parameters to enable the API server")
	}

	server := &http.Server{
		Handler:           a.HTTPHandler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	a.httpMu.Lock()
	if a.httpStopped {
		a.httpMu.Unlock()
		return http.ErrServerClosed
	}
	a.httpServer = server
	a.httpMu.Unlock()

	return server.Serve(l)
}

// httpShutdownGrace bounds how long StopHTTPServer waits for in-flight API
// requests before it closes their connections.
const httpShutdownGrace = 5 * time.Second

// StopHTTPServer stops the API listener started by StartHTTPServer, which
// then returns http.ErrServerClosed. It stops accepting requests at once and
// gives those in flight httpShutdownGrace to finish; a test endpoint that
// streams for a whole measurement outlasts that, so its connection is then
// closed. A StartHTTPServer that has not begun listening yet will not.
func (a *API) StopHTTPServer() error {
	a.httpMu.Lock()
	a.httpStopped = true
	server := a.httpServer
	a.httpServer = nil
	a.httpMu.Unlock()

	if server == nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), httpShutdownGrace)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		closeErr := server.Close()
		if errors.Is(err, context.DeadlineExceeded) && closeErr == nil {
			return nil
		}
		return fmt.Errorf("failed to shut down API server: %w", err)
	}
	return nil
}

func (a *API) handleKeyManagement(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		keys := a.authManager.ListKeys()
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": keys,
		}); err != nil {
			iqlog.Errorf("Error encoding key list response: %v", err)
		}
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *API) handleGenerateKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Role        string `json:"role"`
		Description string `json:"description"`
	}

	if err := decodeJSONBody(w, r, &req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	var role auth.Role
	switch strings.ToLower(req.Role) {
	case "user":
		role = auth.RoleUser
	case "admin":
		role = auth.RoleAdmin
	default:
		http.Error(w, "Invalid role. Must be 'user' or 'admin'", http.StatusBadRequest)
		return
	}

	key, err := a.authManager.GenerateAPIKey(role, req.Description)
	if err != nil {
		http.Error(w, "Failed to generate API key", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"api_key":     key,
		"api-key":     key,
		"role":        req.Role,
		"description": req.Description,
	})
}

func (a *API) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		APIKey string `json:"api_key"`
	}

	if err := decodeJSONBody(w, r, &req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	revoked := a.authManager.RevokeKey(req.APIKey)
	if !revoked {
		http.Error(w, "API key not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"message": "API key revoked successfully",
	}); err != nil {
		iqlog.Errorf("Error encoding revoke key response: %v", err)
	}
}

func (a *API) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"message": "Audit log endpoint - implementation depends on log storage format",
		"note":    "Audit events are logged to the configured audit log file",
	}); err != nil {
		iqlog.Errorf("Error encoding audit log response: %v", err)
	}
}

func (a *API) handleConfigManagement(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.handleGetConfig(w, r)
	case http.MethodPost:
		a.handleSetConfig(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *API) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	config := map[string]interface{}{
		"server-address":    "0.0.0.0",
		"tcp-port":          5201,
		"tls-port":          5202,
		"udp-port":          5201,
		"quic-port":         5202,
		"duration":          10,
		"parallel":          1,
		"tcp-buffer":        0,
		"udp-packet":        1400,
		"udp-bandwidth":     1000,
		"use-tls":           false,
		"tls-listener":      true,
		"use-tcp-fast-open": true,
		"investigate":       false,
		"tls-cert":          "",
		"tls-key":           "",
		"use-ipv6":          true,
		"dns-server-ip":     "8.8.8.8",
		"dns-server-port":   53,
		"dns-queries":       10,
		"dns-serial":        1,
		"dns-parallel":      5,
		"dns-record-type":   "A",
		"dns-record-name":   "www.google.com",
		"http-method":       "GET",
		"http-url":          "https://www.google.com",
		"http-payload":      "",
		"http-payload-file": "",
		"http-queries":      10,
		"http-serial":       1,
		"http-parallel":     5,
		"qos-mode":          "disabled",
		"qos-dscp":          0,
		"qos-bandwidth":     100,
		"json-output":       false,
		"verbose":           false,

		"mp-quic":             false,
		"mp-quic-port":        common.DefaultMPQUICPort,
		"mp-quic-local-addrs": "",
		"mp-quic-scheduler":   common.DefaultMPQUICScheduler,
		"mp-quic-max-paths":   common.DefaultMPQUICMaxPaths,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(config); err != nil {
		iqlog.Errorf("Error encoding config response: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
	}
}

func (a *API) handleSetConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var configUpdate map[string]interface{}
	if err := decodeJSONBody(w, r, &configUpdate); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	sensitiveFields := map[string]bool{
		"api_key":        true,
		"api_admin_key":  true,
		"api_address":    true,
		"api_rate_limit": true,
		"api_audit_log":  true,
	}

	for field := range configUpdate {
		if sensitiveFields[field] {
			http.Error(w, fmt.Sprintf("Cannot modify sensitive field: %s", field), http.StatusForbidden)
			return
		}
	}

	allowedFields := map[string]bool{
		"server_address":    true,
		"tcp_port":          true,
		"udp_port":          true,
		"quic_port":         true,
		"duration":          true,
		"parallel":          true,
		"tcp_buffer":        true,
		"udp_packet":        true,
		"udp_bandwidth":     true,
		"use_tls":           true,
		"tls_listener":      true,
		"use_tcp_fast_open": true,
		"investigate":       true,
		"tls_cert":          true,
		"tls_key":           true,
		"use_ipv6":          true,
		"dns_server_ip":     true,
		"dns_server_port":   true,
		"dns_port":          true,
		"dns_queries":       true,
		"dns_serial":        true,
		"dns_parallel":      true,
		"dns_record_type":   true,
		"dns_record_name":   true,
		"http_method":       true,
		"http_url":          true,
		"http_payload":      true,
		"http_payload_file": true,
		"http_queries":      true,
		"http_serial":       true,
		"http_parallel":     true,
		"qos_mode":          true,
		"qos_dscp":          true,
		"qos_bandwidth":     true,
		"json_output":       true,
		"verbose":           true,

		"mp_quic":             true,
		"mp_quic_port":        true,
		"mp_quic_local_addrs": true,
		"mp_quic_scheduler":   true,
		"mp_quic_max_paths":   true,
	}

	for field := range configUpdate {
		if !allowedFields[field] {
			http.Error(w, fmt.Sprintf("Unknown or disallowed field: %s", field), http.StatusBadRequest)
			return
		}
	}

	if qosMode, ok := configUpdate["qos_mode"].(string); ok {
		if qosMode != "disabled" && qosMode != "default" && qosMode != "specific" && qosMode != "full" {
			http.Error(w, "Invalid QoS mode. Must be one of: disabled, default, specific, full", http.StatusBadRequest)
			return
		}
	}

	if dscp, ok := configUpdate["qos_dscp"].(float64); ok {
		if dscp < 0 || dscp > 63 {
			http.Error(w, "Invalid DSCP value. Must be between 0 and 63", http.StatusBadRequest)
			return
		}
	}

	if httpMethod, ok := configUpdate["http_method"].(string); ok {
		validMethods := map[string]bool{
			"GET": true, "POST": true, "PUT": true, "DELETE": true,
			"HEAD": true, "OPTIONS": true, "PATCH": true,
		}
		if !validMethods[strings.ToUpper(httpMethod)] {
			http.Error(w, "Invalid HTTP method", http.StatusBadRequest)
			return
		}
	}

	if recordType, ok := configUpdate["dns_record_type"].(string); ok {
		validTypes := map[string]bool{
			"A": true, "AAAA": true, "CNAME": true, "MX": true, "TXT": true, "NS": true,
		}
		if !validTypes[strings.ToUpper(recordType)] {
			http.Error(w, "Invalid DNS record type. Must be one of: A, AAAA, CNAME, MX, TXT, NS", http.StatusBadRequest)
			return
		}
	}

	http.Error(w, "runtime configuration updates are not supported; pass test parameters with each request", http.StatusNotImplemented)
}

// serverMPQUICParams is /api/server/start's optional "mp_quic" object.
type serverMPQUICParams struct {
	Port      int    `json:"port"`
	Scheduler string `json:"scheduler"`
	MaxPaths  int    `json:"max_paths"`
}

// options validates the request's MP-QUIC listener settings: nil (no
// listener) when the object was absent. A non-zero port must differ from
// the UDP and QUIC ports, which share its UDP space.
func (p *serverMPQUICParams) options(udpPort, quicPort int) (*common.MPQUICOptions, error) {
	if p == nil {
		return nil, nil
	}
	o := common.MPQUICOptions{Port: p.Port, Scheduler: p.Scheduler, MaxPaths: p.MaxPaths}
	if p.MaxPaths < 0 {
		return nil, fmt.Errorf("mp_quic.max_paths must be between 1 and %d", common.MaxMPQUICMaxPaths)
	}
	if p.Port != 0 && (p.Port == udpPort || p.Port == quicPort) {
		return nil, fmt.Errorf("mp_quic.port %d must differ from udp_port and quic_port", p.Port)
	}
	if err := common.ValidateMPQUICOptions(o, runtime.GOOS); err != nil {
		return nil, err
	}
	return &o, nil
}

// handleMPQUICTest runs the MP-QUIC test (POST /api/test/mp_quic) against
// a server started with --mp-quic (or /api/server/start with "mp_quic"):
// server_addr, server_mp_quic_port (0 = 5203), local_addrs (one path per
// address of the server's family), scheduler, max_paths, size (default
// large), duration, one_way, verbose and use_ipv6. Options this host
// cannot honour (e.g. several local addresses on Windows) are a 400.
func (a *API) handleMPQUICTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var params struct {
		ServerAddr       string          `json:"server_addr"`
		ServerMPQUICPort int             `json:"server_mp_quic_port"`
		LocalAddrs       []string        `json:"local_addrs"`
		Scheduler        string          `json:"scheduler"`
		MaxPaths         int             `json:"max_paths"`
		Size             common.TestSize `json:"size"`
		Duration         int             `json:"duration"`
		OneWay           bool            `json:"one_way"`
		Verbose          bool            `json:"verbose"`
		UseIPv6          bool            `json:"use_ipv6"`
	}
	if err := decodeJSONBody(w, r, &params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if params.ServerAddr == "" {
		http.Error(w, "server_addr is required", http.StatusBadRequest)
		return
	}
	if err := validateTestLimits(params.Duration, 0); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if params.MaxPaths < 0 {
		http.Error(w, fmt.Sprintf("max_paths must be between 1 and %d", common.MaxMPQUICMaxPaths), http.StatusBadRequest)
		return
	}
	opts := common.MPQUICOptions{
		Port:       params.ServerMPQUICPort,
		LocalAddrs: params.LocalAddrs,
		Scheduler:  params.Scheduler,
		MaxPaths:   params.MaxPaths,
	}
	if err := common.ValidateMPQUICOptions(opts, runtime.GOOS); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	size := params.Size
	if size == "" {
		size = common.LargeTest
	}

	release, ok := a.acquireTestSlot(w)
	if !ok {
		return
	}
	defer release()

	c := a.setClient(client.NewClient(params.ServerAddr, 0, 0, 0, 0, 53, "8.8.8.8", params.Verbose, false, params.UseIPv6, false, true, nil))
	c.SetContext(r.Context())
	testReq := common.ConfigToTestRequest(params.ServerAddr, 0, 0, 0, 0, 53, "8.8.8.8", params.Verbose, false, params.UseIPv6, false, true, nil).
		WithMPQUICParams(common.QUICTestParams{Size: size, Duration: params.Duration, OneWay: params.OneWay})
	testReq.MPQUIC = opts
	result, err := c.RunMPQUICTestWithRequest(testReq, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// clientForRequest builds an independent client from this request's
// server settings and attaches ctx to stop work on cancellation.
func (a *API) clientForRequest(ctx context.Context, testReq *common.TestRequest) *client.Client {
	c := a.setClient(client.NewClient(
		testReq.ServerAddr, testReq.ServerTCPPort, testReq.ServerTLSPort,
		testReq.ServerUDPPort, testReq.ServerQUICPort, testReq.DNSServerPort,
		testReq.DNSServerIP, testReq.Verbose, testReq.UseTLS, testReq.UseIPv6,
		testReq.TLSVerifyCert, testReq.TLSSessionResume, nil,
	))
	c.SetContext(ctx)
	return c
}

// RunTestsWithRequest executes multiple tests based on a TestRequest
func (a *API) RunTestsWithRequest(ctx context.Context, testReq *common.TestRequest) (*common.MultiTestResults, error) {
	return a.clientForRequest(ctx, testReq).RunTestsWithRequest(testReq)
}

// RunSingleTestWithRequest executes a single test based on a TestRequest
func (a *API) RunSingleTestWithRequest(ctx context.Context, testReq *common.TestRequest) (*common.TestResult, error) {
	return a.clientForRequest(ctx, testReq).RunSingleTestWithRequest(testReq)
}
