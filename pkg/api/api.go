// Package api exposes measurement controls through HTTP endpoints.
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/iqhive/netsplain/pkg/auth"
	"github.com/iqhive/netsplain/pkg/client"
	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/server"
)

// API handles HTTP measurement requests.
type API struct {
	server      *server.Server
	client      *client.Client
	authManager *auth.AuthManager
}

// NewAPI constructs the HTTP measurement interface.
func NewAPI(authManager *auth.AuthManager) *API {
	return &API{authManager: authManager}
}

func (a *API) StartServer(ctx context.Context, address string, tcpPort int, udpPort int, quicPort int, verbose bool, useTLS bool, tlsCertFile, tlsKeyFile string) error {
	if a.server != nil {
		return fmt.Errorf("server already running")
	}

	a.server = server.NewServer(address, tcpPort, udpPort, quicPort, verbose, useTLS, tlsCertFile, tlsKeyFile)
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

func (a *API) RunTCPTest(ctx context.Context, serverAddr string, serverTCPPort int, size common.TestSize, parallel int, duration int, bufferSize int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	a.client = client.NewClient(serverAddr, serverTCPPort, 0, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6)
	return a.client.RunTCPTest(common.TCPTestParams{
		Size:       size,
		Parallel:   parallel,
		Duration:   duration,
		BufferSize: bufferSize,
	})
}

func (a *API) RunUDPTest(ctx context.Context, serverAddr string, serverUDPPort int, size common.TestSize, duration int, bandwidth int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	a.client = client.NewClient(serverAddr, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6)
	return a.client.RunUDPTest(common.UDPTestParams{
		Size:      size,
		Duration:  duration,
		Bandwidth: bandwidth,
	})
}

// DiscoverMTU probes the path to the server over UDP and returns the discovered MTU in bytes.
func (a *API) DiscoverMTU(ctx context.Context, serverAddr string, serverUDPPort int, verbose bool, useTLS bool, useIPv6 bool) (int, error) {
	a.client = client.NewClient(serverAddr, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6)
	return a.client.DiscoverMTU()
}

// RunDNSTest queries the specified DNS server for the requested record and measures lookup times.
func (a *API) RunDNSTest(ctx context.Context, dnsServer string, dnsPort int, queries int, serial int, parallel int, recordType string, recordName string, verbose bool) (*common.TestResult, error) {
	a.client = client.NewClient("", 0, 0, 0, dnsPort, dnsServer, verbose, false, false)
	return a.client.RunDNSTest(common.DNSTestParams{
		Queries:    queries,
		Serial:     serial,
		Parallel:   parallel,
		RecordType: recordType,
		RecordName: recordName,
	})
}

// RunHTTPTest sends the requested HTTP method to the supplied URL and measures the responses.
func (a *API) RunHTTPTest(ctx context.Context, url string, method string, payload string, payloadFile string, queries int, serial int, parallel int, verbose bool) (*common.TestResult, error) {
	a.client = client.NewClient("", 0, 0, 0, 53, "8.8.8.8", verbose, false, false)
	return a.client.RunHTTPTest(common.HTTPTestParams{
		Method:      method,
		URL:         url,
		Payload:     payload,
		PayloadFile: payloadFile,
		Queries:     queries,
		Serial:      serial,
		Parallel:    parallel,
	})
}

// RunQoSTest sends marked traffic to the UDP listener to measure how the path treats DSCP.
func (a *API) RunQoSTest(ctx context.Context, serverAddr string, serverUDPPort int, mode string, dscp int, duration int, bandwidth int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestResult, error) {
	a.client = client.NewClient(serverAddr, 0, serverUDPPort, 0, 53, "8.8.8.8", verbose, useTLS, useIPv6)
	return a.client.RunQoSTest(common.QoSTestParams{
		Mode:      mode,
		DSCP:      dscp,
		Duration:  duration,
		Bandwidth: bandwidth,
	})
}

func (a *API) RunFullTest(ctx context.Context, serverAddr string, serverTCPPort int, serverUDPPort int, serverQUICPort int, runTCP bool, runUDP bool, runMTU bool, parallel int, duration int, tcpBufferSize int, udpBandwidth int, verbose bool, useTLS bool, useIPv6 bool) (*common.TestSummary, error) {
	a.client = client.NewClient(serverAddr, serverTCPPort, serverUDPPort, serverQUICPort, 53, "8.8.8.8", verbose, useTLS, useIPv6)

	summary := &common.TestSummary{
		ServerAddress:  serverAddr,
		ServerTCPPort:  serverTCPPort,
		ServerUDPPort:  serverUDPPort,
		ServerQUICPort: serverQUICPort,
		StartTime:      time.Now(),
	}

	if runTCP {
		result, err := a.client.RunTCPTest(common.TCPTestParams{
			Size:       common.SmallTest,
			Parallel:   parallel,
			Duration:   duration,
			BufferSize: tcpBufferSize,
		})
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunTCPTest(common.TCPTestParams{
			Size:       common.MediumTest,
			Parallel:   parallel,
			Duration:   duration,
			BufferSize: tcpBufferSize,
		})
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunTCPTest(common.TCPTestParams{
			Size:       common.LargeTest,
			Parallel:   parallel,
			Duration:   duration,
			BufferSize: tcpBufferSize,
		})
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}
	}

	if runUDP {
		result, err := a.client.RunUDPTest(common.UDPTestParams{
			Size:      common.SmallTest,
			Duration:  duration,
			Bandwidth: udpBandwidth,
		})
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunUDPTest(common.UDPTestParams{
			Size:      common.MediumTest,
			Duration:  duration,
			Bandwidth: udpBandwidth,
		})
		if err == nil && result != nil {
			summary.Results = append(summary.Results, *result)
		}

		result, err = a.client.RunUDPTest(common.UDPTestParams{
			Size:      common.LargeTest,
			Duration:  duration,
			Bandwidth: udpBandwidth,
		})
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
		if err := json.NewEncoder(w).Encode(map[string]string{"status": "ok"}); err != nil {
			log.Printf("Error encoding health response: %v", err)
		}
	})

	mux.HandleFunc("/api/server/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			Address     string `json:"address"`
			TCPPort     int    `json:"tcp_port"`
			UDPPort     int    `json:"udp_port"`
			QUICPort    int    `json:"quic_port"`
			Verbose     bool   `json:"verbose"`
			UseTLS      bool   `json:"use_tls"`
			TLSCertFile string `json:"tls_cert_file"`
			TLSKeyFile  string `json:"tls_key_file"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if err := a.StartServer(r.Context(), params.Address, params.TCPPort, params.UDPPort, params.QUICPort, params.Verbose, params.UseTLS, params.TLSCertFile, params.TLSKeyFile); err != nil {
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
			ServerAddr     string          `json:"server_addr"`
			ServerTCPPort  int             `json:"server_tcp_port"`
			ServerUDPPort  int             `json:"server_udp_port"`
			ServerQUICPort int             `json:"server_quic_port"`
			Size           common.TestSize `json:"size"`
			Parallel       int             `json:"parallel"`
			Duration       int             `json:"duration"`
			BufferSize     int             `json:"buffer_size"`
			Verbose        bool            `json:"verbose"`
			UseTLS         bool            `json:"use_tls"`
			UseIPv6        bool            `json:"use_ipv6"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		result, err := a.RunTCPTest(
			r.Context(),
			params.ServerAddr,
			params.ServerTCPPort,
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
			ServerAddr     string          `json:"server_addr"`
			ServerTCPPort  int             `json:"server_tcp_port"`
			ServerUDPPort  int             `json:"server_udp_port"`
			ServerQUICPort int             `json:"server_quic_port"`
			Size           common.TestSize `json:"size"`
			Duration       int             `json:"duration"`
			Bandwidth      int             `json:"bandwidth"`
			Verbose        bool            `json:"verbose"`
			UseTLS         bool            `json:"use_tls"`
			UseIPv6        bool            `json:"use_ipv6"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		result, err := a.RunUDPTest(
			r.Context(),
			params.ServerAddr,
			params.ServerUDPPort,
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

	mux.HandleFunc("/api/test/dns", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			DNSServer  string `json:"dns_server"`
			DNSPort    int    `json:"dns_port"`
			Queries    int    `json:"queries"`
			Serial     int    `json:"serial"`
			Parallel   int    `json:"parallel"`
			RecordType string `json:"record_type"`
			RecordName string `json:"record_name"`
			Verbose    bool   `json:"verbose"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		result, err := a.RunDNSTest(
			r.Context(),
			params.DNSServer,
			params.DNSPort,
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
			log.Printf("Error encoding response: %v", err)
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

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		result, err := a.RunHTTPTest(
			r.Context(),
			params.URL,
			params.Method,
			params.Payload,
			params.PayloadFile,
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
			log.Printf("Error encoding response: %v", err)
		}
	})

	mux.HandleFunc("/api/test/qos", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr    string `json:"server_addr"`
			ServerUDPPort int    `json:"server_udp_port"`
			Mode          string `json:"mode"`
			DSCP          int    `json:"dscp"`
			Duration      int    `json:"duration"`
			Bandwidth     int    `json:"bandwidth"`
			Verbose       bool   `json:"verbose"`
			UseTLS        bool   `json:"use_tls"`
			UseIPv6       bool   `json:"use_ipv6"`
		}

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if params.Mode == "" {
			params.Mode = "disabled"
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

	mux.HandleFunc("/api/test/full", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var params struct {
			ServerAddr     string `json:"server_addr"`
			ServerTCPPort  int    `json:"server_tcp_port"`
			ServerUDPPort  int    `json:"server_udp_port"`
			ServerQUICPort int    `json:"server_quic_port"`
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

		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		summary, err := a.RunFullTest(
			r.Context(),
			params.ServerAddr,
			params.ServerTCPPort,
			params.ServerUDPPort,
			params.ServerQUICPort,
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

		type contextKey string
		const (
			apiKeyContextKey    contextKey = "api_key"
			startTimeContextKey contextKey = "start_time"
		)
		r = r.WithContext(context.WithValue(r.Context(), apiKeyContextKey, keyInfo))
		r = r.WithContext(context.WithValue(r.Context(), startTimeContextKey, startTime))

		next.ServeHTTP(w, r)
	})
}

func (a *API) adminMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		type contextKey string
		const (
			apiKeyContextKey    contextKey = "api_key"
			startTimeContextKey contextKey = "start_time"
		)
		keyInfo, ok := r.Context().Value(apiKeyContextKey).(*auth.APIKey)
		if !ok || keyInfo.Role != auth.RoleAdmin {
			startTime := r.Context().Value(startTimeContextKey).(time.Time)
			a.logAuditEvent(r, http.StatusForbidden, time.Since(startTime), keyInfo.Key, string(keyInfo.Role), "Admin access required")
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

// StartHTTPServer serves the API on addr and blocks until the HTTP server stops or fails.
func (a *API) StartHTTPServer(addr string) error {
	if a.authManager == nil {
		return fmt.Errorf("authentication manager not configured. Please set API authentication parameters to enable the API server")
	}

	server := &http.Server{
		Addr:    addr,
		Handler: a.HTTPHandler(),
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
			log.Printf("Error encoding key list response: %v", err)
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

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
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
		"api_key":     key,
		"role":        req.Role,
		"description": req.Description,
	}); err != nil {
		log.Printf("Error encoding generate key response: %v", err)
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

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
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
		log.Printf("Error encoding revoke key response: %v", err)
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
		log.Printf("Error encoding audit log response: %v", err)
	}
}
