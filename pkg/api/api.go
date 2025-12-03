// Package api serves measurement requests over HTTP.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

type API struct {
	mu          sync.Mutex
	server      *server.Server
	client      *client.Client
	authManager *auth.AuthManager
}

func NewAPI(authManager *auth.AuthManager) *API {
	return &API{authManager: authManager}
}

// maxRequestBodyBytes bounds every JSON request body: test parameters are a
// few hundred bytes, so anything larger is a mistake or an attack.
const maxRequestBodyBytes = 1 << 20

// decodeJSONBody decodes the request body into dst, refusing bodies larger
// than maxRequestBodyBytes.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

func (a *API) StartServer(ctx context.Context, address string, tcpPort int, tlsPort int, udpPort int, quicPort int, verbose bool, useTLS bool, tlsCertFile, tlsKeyFile string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.server != nil {
		return fmt.Errorf("server already running")
	}

	srv := server.NewServer(address, tcpPort, tlsPort, udpPort, quicPort, verbose, useTLS, tlsCertFile, tlsKeyFile)
	if err := srv.Start(); err != nil {
		// Leave no half-started server behind, or every later StartServer
		// would report "server already running".
		return err
	}
	a.server = srv
	return nil
}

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

func (a *API) RunTCPTest(ctx context.Context, serverAddr string, serverTCPPort int, serverTLSPort int, size common.TestSize, payloadSize int, parallel int, duration int, bufferSize int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	// The TLS port was dropped here, so use-tls requests dialed port 0.
	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, serverTLSPort, 0, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	return c.RunTCPTestWithProgress(common.TCPTestParams{
		Size:        size,
		PayloadSize: payloadSize,
		Parallel:    parallel,
		Duration:    duration,
		BufferSize:  bufferSize,
		UseTLS:      useTLS,
	}, nil, nil)
}

func (a *API) RunUDPTest(ctx context.Context, serverAddr string, serverUDPPort int, size common.TestSize, payloadSize int, duration int, bandwidth int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, 0, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	return c.RunUDPTestWithProgress(common.UDPTestParams{
		Size:        size,
		PayloadSize: payloadSize,
		Duration:    duration,
		Bandwidth:   bandwidth,
	}, nil, nil)
}

func (a *API) DiscoverMTU(ctx context.Context, serverAddr string, serverUDPPort int, verbose bool, useTLS bool, useIPv6 bool) (int, error) {
	c := a.setClient(client.NewClient(serverAddr, 0, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	return c.DiscoverMTUWithProgress(nil)
}

func (a *API) RunTCPFastOpenMTUTest(ctx context.Context, serverAddr string, serverTCPPort int, size common.TestSize, payloadSize int, parallel int, duration int, bufferSize int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, 0, 0, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	return c.RunTCPFastOpenMTUTest(common.TCPTestParams{
		Size:        size,
		PayloadSize: payloadSize,
		Parallel:    parallel,
		Duration:    duration,
		BufferSize:  bufferSize,
		UseFastOpen: true,
		MTUHint:     0, // Will test specific MTU sizes: 1400, 1450, 1500
	})
}

func (a *API) RunDNSTest(ctx context.Context, dnsServer string, dnsPort int, queries int, serial int, parallel int, recordType string, recordName string, verbose bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient("", 0, 0, 0, 0, dnsPort, dnsServer, verbose, false, false, false, true, nil))
	return c.RunDNSTestWithProgress(common.DNSTestParams{
		Queries:    queries,
		Serial:     serial,
		Parallel:   parallel,
		RecordType: recordType,
		RecordName: recordName,
	}, nil)
}

func (a *API) RunHTTPTest(ctx context.Context, url string, method string, payload string, payloadFile string, queries int, serial int, parallel int, verbose bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient("", 0, 0, 0, 0, 53, "8.8.8.8", verbose, false, false, false, true, nil))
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

func (a *API) RunQoSTest(ctx context.Context, serverAddr string, serverUDPPort int, mode string, dscp int, duration int, bandwidth int, numDSCPPackets int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, 0, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
	return c.RunQoSTestWithProgress(common.QoSTestParams{
		Mode:           mode,
		DSCP:           dscp,
		Duration:       duration,
		Bandwidth:      bandwidth,
		NumDSCPPackets: numDSCPPackets,
	}, nil)
}

func (a *API) RunBufferbloatTest(ctx context.Context, serverAddr string, serverTCPPort int, serverTLSPort int, serverUDPPort int, serverQUICPort int, duration int, probeHz int, bandwidth int, packetSize int, protoLoad string, protoTest string, enablePCAP bool, uplink bool, downlink bool, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, serverTLSPort, serverUDPPort, serverQUICPort, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))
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
// the error explains why each one failed.
func (a *API) RunFullTest(ctx context.Context, serverAddr string, serverTCPPort int, serverTLSPort int, serverUDPPort int, serverQUICPort int, serverDNSPort int, runTCP bool, runUDP bool, runMTU bool, parallel int, duration int, tcpBufferSize int, udpBandwidth int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestSummary, error) {
	if !runTCP && !runUDP && !runMTU {
		return nil, fmt.Errorf("no tests selected")
	}

	c := a.setClient(client.NewClient(serverAddr, serverTCPPort, serverTLSPort, serverUDPPort, serverQUICPort, 53, "8.8.8.8", verbose, useTLS, useIPv6, false, true, nil))

	summary := &common.TestSummary{
		ServerAddress:  serverAddr,
		ServerTCPPort:  serverTCPPort,
		ServerTLSPort:  serverTLSPort,
		ServerUDPPort:  serverUDPPort,
		ServerQUICPort: serverQUICPort,
		ServerDNSPort:  serverDNSPort,
		StartTime:      time.Now(),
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
			})
			if err == nil && fastOpenResult != nil {
				fastOpenResult.Type = common.TCPFastOpenTest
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
			})
			if err == nil && tlsFastOpenResult != nil {
				tlsFastOpenResult.Type = common.TLSFastOpenTest
			}
			record(fmt.Sprintf("tls fast open %v", size), tlsFastOpenResult, err)
		}
	}

	if runUDP {
		for _, size := range sizes {
			result, err := c.RunUDPTest(common.UDPTestParams{
				Size:        size,
				PayloadSize: 1400,
				Duration:    duration,
				Bandwidth:   udpBandwidth,
			})
			record(fmt.Sprintf("udp %v", size), result, err)
		}
	}

	summary.EndTime = time.Now()
	if len(summary.Results) == 0 {
		return nil, fmt.Errorf("no test produced a result: %w", errors.Join(errs...))
	}
	return summary, nil
}

func (a *API) HTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(map[string]string{"status": "ok"}); err != nil {
			iqlog.Errorf("Error encoding health response: %v", err)
		}
	})

	mux.HandleFunc("/api/server/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			Address     string `json:"address"`
			TCPPort     int    `json:"tcp-port"`
			TLSPort     int    `json:"tls-port"`
			UDPPort     int    `json:"udp-port"`
			QUICPort    int    `json:"quic-port"`
			Verbose     bool   `json:"verbose"`
			UseTLS      bool   `json:"use-tls"`
			TLSCertFile string `json:"tls-cert-file"`
			TLSKeyFile  string `json:"tls-key-file"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if err := a.StartServer(r.Context(), params.Address, params.TCPPort, params.TLSPort, params.UDPPort, params.QUICPort, params.Verbose, params.UseTLS, params.TLSCertFile, params.TLSKeyFile); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(map[string]string{"status": "server started"}); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(map[string]string{"status": "server stopped"}); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
	})

	mux.HandleFunc("/api/test/tcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string          `json:"server-addr"`
			ServerTCPPort  int             `json:"server-tcp-port"`
			ServerTLSPort  int             `json:"server-tls-port"`
			ServerUDPPort  int             `json:"server-udp-port"`
			ServerQUICPort int             `json:"server-quic-port"`
			Size           common.TestSize `json:"size"`
			PayloadSize    int             `json:"payload-size"`
			Parallel       int             `json:"parallel"`
			Duration       int             `json:"duration"`
			BufferSize     int             `json:"buffer-size"`
			Verbose        bool            `json:"verbose"`
			UseTLS         bool            `json:"use-tls"`
			UseIPv6        bool            `json:"use-ipv6"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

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
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
	})

	mux.HandleFunc("/api/test/udp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string          `json:"server-addr"`
			ServerTCPPort  int             `json:"server-tcp-port"`
			ServerTLSPort  int             `json:"server-tls-port"`
			ServerUDPPort  int             `json:"server-udp-port"`
			ServerQUICPort int             `json:"server-quic-port"`
			Size           common.TestSize `json:"size"`
			PayloadSize    int             `json:"payload-size"`
			Duration       int             `json:"duration"`
			Bandwidth      int             `json:"bandwidth"`
			Verbose        bool            `json:"verbose"`
			UseTLS         bool            `json:"use-tls"`
			UseIPv6        bool            `json:"use-ipv6"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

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
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		c := a.setClient(client.NewClient(params.ServerAddr, 0, 0, 0, params.ServerQUICPort, 53, "8.8.8.8", params.Verbose, params.UseTLS, params.UseIPv6, false, true, nil))
		result, err := c.RunQUICTest(common.QUICTestParams{
			Size:     params.Size,
			Duration: params.Duration,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
	})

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

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(map[string]int{"mtu": mtu, "mtu-hint": params.MTUHint}); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		c := a.setClient(client.NewClient(params.ServerAddr, params.ServerTCPPort, params.ServerTLSPort, 0, 0, 53, "8.8.8.8", params.Verbose, params.UseTLS, params.UseIPv6, false, true, nil))
		result, err := c.RunTCPTest(common.TCPTestParams{
			Size:        params.Size,
			Parallel:    params.Parallel,
			Duration:    params.Duration,
			BufferSize:  params.BufferSize,
			UseFastOpen: true,
			MTUHint:     params.MTUHint,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		result.Type = common.TCPFastOpenTest
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// TLS is what distinguishes this endpoint: the client is created with
		// useTLS and the TLS port, and the params say so too.
		c := a.setClient(client.NewClient(params.ServerAddr, params.ServerTCPPort, params.ServerTLSPort, 0, 0, 53, "8.8.8.8", params.Verbose, true, params.UseIPv6, params.TLSVerifyCert, params.SessionResume, nil))
		result, err := c.RunTCPTest(common.TCPTestParams{
			Size:        params.Size,
			Parallel:    params.Parallel,
			Duration:    params.Duration,
			BufferSize:  params.BufferSize,
			UseFastOpen: true,
			MTUHint:     params.MTUHint,
			UseTLS:      true,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		result.Type = common.TLSFastOpenTest
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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

		// Zero means "default"; anything outside the TCP MSS option (uint16)
		// or IP TTL (uint8) range is a client error.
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
		result, err := c.RunMSSClampTest(common.MSSClampTestParams{
			OriginalMSS: params.OriginalMSS,
			MaxTTL:      params.MaxTTL,
		})

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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

		// payload_file names a file on the API server's own filesystem; an
		// API-key holder could read any local file and have it sent to an
		// arbitrary URL. Only inline payloads are accepted over the API.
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

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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

			Verbose bool `json:"verbose"`
			UseTLS  bool `json:"use_tls"`
			UseIPv6 bool `json:"use_ipv6"`
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if params.Mode == "" {
			// "disabled" is rejected by the client, so every mode-less
			// request was a 500; default to the standard burst run.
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
			params.Verbose,
			params.UseTLS,
			params.UseIPv6,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(result); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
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
		}

		if err := decodeJSONBody(w, r, &params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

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
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(summary); err != nil {
			iqlog.Errorf("Error encoding response: %v", err)
		}
	})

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

// Context keys shared by the authentication and admin middleware.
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

		next.ServeHTTP(w, r)
	})
}

func (a *API) adminMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyInfo, _ := r.Context().Value(apiKeyContextKey).(*auth.APIKey)
		startTime := time.Now()
		if startVal, ok := r.Context().Value(startTimeContextKey).(time.Time); ok {
			startTime = startVal
		}
		if keyInfo == nil || keyInfo.Role != auth.RoleAdmin {
			keyDesc := "<none>"
			role := ""
			if keyInfo != nil {
				keyDesc = keyInfo.Key
				role = string(keyInfo.Role)
			}
			a.logAuditEvent(r, http.StatusForbidden, time.Since(startTime), keyDesc, role, "Admin access required")
			http.Error(w, "Admin access required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) logAuditEvent(r *http.Request, statusCode int, duration time.Duration, apiKey string, role string, errorMsg string) {
	keyPrefix := ""
	switch {
	case len(apiKey) > 8:
		keyPrefix = apiKey[:8] + "..."

	case apiKey != "":
		keyPrefix = apiKey + "..."
	}

	event := auth.AuditEvent{
		Timestamp:  time.Now(),
		ClientIP:   auth.GetClientIP(r),
		APIKey:     keyPrefix,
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

func (a *API) StartHTTPServer(addr string) error {
	if a.authManager == nil {
		return fmt.Errorf("authentication manager not configured. Please set API authentication parameters to enable the API server")
	}

	server := &http.Server{
		Addr:              addr,
		Handler:           a.HTTPHandler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		// ReadTimeout/WriteTimeout are left unset: test endpoints may stream
		// for the full duration of a measurement.
	}

	return server.ListenAndServe()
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

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"api-key":     key,
		"role":        req.Role,
		"description": req.Description,
	}); err != nil {
		iqlog.Errorf("Error encoding generate key response: %v", err)
	}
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
		"tcp-buffer":        128,
		"udp-packet":        1400,
		"udp-bandwidth":     1000,
		"use-tls":           false,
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
		"api-key":        true,
		"api-admin-key":  true,
		"api-address":    true,
		"api-rate-limit": true,
		"api-audit-log":  true,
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

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"message":        "Configuration updated successfully",
		"updated_fields": len(configUpdate),
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		iqlog.Errorf("Error encoding config update response: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
	}
}

// clientForRequest builds a client from the request's own server settings.
// Reusing a client left behind by an earlier call would silently run the
// test against that call's server address and ports.
func (a *API) clientForRequest(testReq *common.TestRequest) *client.Client {
	return a.setClient(client.NewClient(
		testReq.ServerAddr, testReq.ServerTCPPort, testReq.ServerTLSPort,
		testReq.ServerUDPPort, testReq.ServerQUICPort, testReq.DNSServerPort,
		testReq.DNSServerIP, testReq.Verbose, testReq.UseTLS, testReq.UseIPv6,
		testReq.TLSVerifyCert, testReq.TLSSessionResume, nil,
	))
}

// RunTestsWithRequest executes multiple tests based on a TestRequest
func (a *API) RunTestsWithRequest(ctx context.Context, testReq *common.TestRequest) (*common.MultiTestResults, error) {
	return a.clientForRequest(testReq).RunTestsWithRequest(testReq)
}

// RunSingleTestWithRequest executes a single test based on a TestRequest
func (a *API) RunSingleTestWithRequest(ctx context.Context, testReq *common.TestRequest) (*common.TestResult, error) {
	return a.clientForRequest(testReq).RunSingleTestWithRequest(testReq)
}
