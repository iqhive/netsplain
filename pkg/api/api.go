// Package api exposes measurement controls through HTTP endpoints.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// API handles HTTP measurement requests.
type API struct {
	server *server.Server
	client *client.Client
	apiKey string
}

// NewAPI constructs the HTTP measurement interface.
func NewAPI(apiKey string) *API {
	return &API{apiKey: apiKey}
}

func (a *API) StartServer(ctx context.Context, address string, port int, verbose bool, useTLS bool, tlsCertFile, tlsKeyFile string) error {
	if a.server != nil {
		return fmt.Errorf("server already running")
	}

	a.server = server.NewServer(address, port, verbose, useTLS, tlsCertFile, tlsKeyFile)
	return a.server.Start()
}

// StopServer stops the measurement server managed by this API. It returns an error if none is running.
func (a *API) StopServer() error {
	if a.server == nil {
		return fmt.Errorf("no server running")
	}

	err := a.server.Stop()
	a.server = nil
	return err
}

func (a *API) RunTCPTest(ctx context.Context, serverAddr string, serverPort int, size common.TestSize, parallel int, duration int, bufferSize int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	a.client = client.NewClient(serverAddr, serverPort, verbose, useTLS, useIPv6)
	return a.client.RunTCPTest(size, parallel, duration, bufferSize)
}

func (a *API) RunUDPTest(ctx context.Context, serverAddr string, serverPort int, size common.TestSize, duration int, bandwidth int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	a.client = client.NewClient(serverAddr, serverPort, verbose, useTLS, useIPv6)
	return a.client.RunUDPTest(size, duration, bandwidth)
}

// DiscoverMTU probes the path to the server over UDP and returns the discovered MTU in bytes.
func (a *API) DiscoverMTU(ctx context.Context, serverAddr string, serverPort int, verbose bool, useTLS bool, useIPv6 bool) (int, error) {
	a.client = client.NewClient(serverAddr, serverPort, verbose, useTLS, useIPv6)
	return a.client.DiscoverMTU()
}

func (a *API) RunFullTest(ctx context.Context, serverAddr string, serverPort int, runTCP bool, runUDP bool, runMTU bool, parallel int, duration int, tcpBufferSize int, udpBandwidth int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestSummary, error) {
	a.client = client.NewClient(serverAddr, serverPort, verbose, useTLS, useIPv6)

	summary := &common.TestSummary{
		ServerAddress: serverAddr,
		ServerPort:    serverPort,
		StartTime:     time.Now(),
	}

	if runTCP {
		result, err := a.client.RunTCPTest(common.SmallTest, parallel, duration, tcpBufferSize)
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunTCPTest(common.MediumTest, parallel, duration, tcpBufferSize)
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunTCPTest(common.LargeTest, parallel, duration, tcpBufferSize)
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}
	}

	if runUDP {
		result, err := a.client.RunUDPTest(common.SmallTest, duration, udpBandwidth)
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunUDPTest(common.MediumTest, duration, udpBandwidth)
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunUDPTest(common.LargeTest, duration, udpBandwidth)
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}
	}

	if runMTU {
		mtu, err := a.client.DiscoverMTU()
		if err == nil {
			result := common.TestResult{
				Type:      common.MTUTest,
				MTU:       mtu,
				StartTime: time.Now(),
				EndTime:   time.Now(),
			}
			summary.Results = append(summary.Results, result)
		}
	}

	summary.EndTime = time.Now()
	return summary, nil
}

// HTTPHandler returns the handler for server control and measurement requests. It can be mounted on an existing HTTP server.
func (a *API) HTTPHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/api/server/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			Address     string `json:"address"`
			Port        int    `json:"port"`
			Verbose     bool   `json:"verbose"`
			UseTLS      bool   `json:"use_tls"`
			TLSCertFile string `json:"tls_cert_file"`
			TLSKeyFile  string `json:"tls_key_file"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if err := a.StartServer(r.Context(), params.Address, params.Port, params.Verbose, params.UseTLS, params.TLSCertFile, params.TLSKeyFile); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(map[string]string{"status": "server started"}); err != nil {
			log.Printf("Error encoding response: %v", err)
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
			log.Printf("Error encoding response: %v", err)
		}
	})

	mux.HandleFunc("/api/test/tcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr string          `json:"server_addr"`
			ServerPort int             `json:"server_port"`
			Size       common.TestSize `json:"size"`
			Parallel   int             `json:"parallel"`
			Duration   int             `json:"duration"`
			BufferSize int             `json:"buffer_size"`
			Verbose    bool            `json:"verbose"`
			UseTLS     bool            `json:"use_tls"`
			UseIPv6    bool            `json:"use_ipv6"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		result, err := a.RunTCPTest(
			r.Context(),
			params.ServerAddr,
			params.ServerPort,
			params.Size,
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
			log.Printf("Error encoding response: %v", err)
		}
	})

	mux.HandleFunc("/api/test/udp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr string          `json:"server_addr"`
			ServerPort int             `json:"server_port"`
			Size       common.TestSize `json:"size"`
			Duration   int             `json:"duration"`
			Bandwidth  int             `json:"bandwidth"`
			Verbose    bool            `json:"verbose"`
			UseTLS     bool            `json:"use_tls"`
			UseIPv6    bool            `json:"use_ipv6"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		result, err := a.RunUDPTest(
			r.Context(),
			params.ServerAddr,
			params.ServerPort,
			params.Size,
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
			log.Printf("Error encoding response: %v", err)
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
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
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
		if err := json.NewEncoder(w).Encode(map[string]int{"mtu": mtu}); err != nil {
			log.Printf("Error encoding response: %v", err)
		}
	})

	mux.HandleFunc("/api/test/full", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr    string `json:"server_addr"`
			ServerPort    int    `json:"server_port"`
			RunTCP        bool   `json:"run_tcp"`
			RunUDP        bool   `json:"run_udp"`
			RunMTU        bool   `json:"run_mtu"`
			Parallel      int    `json:"parallel"`
			Duration      int    `json:"duration"`
			TCPBufferSize int    `json:"tcp_buffer_size"`
			UDPBandwidth  int    `json:"udp_bandwidth"`
			Verbose       bool   `json:"verbose"`
			UseTLS        bool   `json:"use_tls"`
			UseIPv6       bool   `json:"use_ipv6"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		summary, err := a.RunFullTest(
			r.Context(),
			params.ServerAddr,
			params.ServerPort,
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
			log.Printf("Error encoding response: %v", err)
		}
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			mux.ServeHTTP(w, r)
			return
		}

		a.authMiddleware(mux).ServeHTTP(w, r)
	})
}

func (a *API) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiKey := r.Header.Get("X-API-Key")

		if a.apiKey == "" {
			http.Error(w, "API server configuration error: No API key configured", http.StatusInternalServerError)
			log.Printf("API request rejected: No API key configured on server")
			return
		}

		if apiKey == "" {
			http.Error(w, "Unauthorized: Missing API key. Please provide your API key in the X-API-Key header", http.StatusUnauthorized)
			return
		}

		if apiKey != a.apiKey {
			http.Error(w, "Unauthorized: Invalid API key", http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// StartHTTPServer serves the API on addr and blocks until the HTTP server stops or fails.
func (a *API) StartHTTPServer(addr string) error {
	if a.apiKey == "" {
		return fmt.Errorf("API key not configured. Please set the 'api_key' configuration parameter to enable the API server")
	}

	server := &http.Server{
		Addr:    addr,
		Handler: a.HTTPHandler(),
	}

	return server.ListenAndServe()
}
