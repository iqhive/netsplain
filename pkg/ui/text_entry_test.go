package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/iqhive/netsplain/pkg/common"
)

func TestNormaliseEndpoint(t *testing.T) {
	cases := map[string]string{
		"localhost:5200/":           "http://localhost:5200",
		"localhost:5200":            "http://localhost:5200",
		"https://x/":                "https://x",
		"https://x///":              "https://x",
		"http://x":                  "http://x",
		"  http://x/  ":             "http://x",
		"192.0.2.1:5200/":           "http://192.0.2.1:5200",
		"[2001:db8::1]:5200":        "http://[2001:db8::1]:5200",
		"https://api.example/base/": "https://api.example/base",
		"":                          "",
	}
	for in, want := range cases {
		if got := normaliseEndpoint(in); got != want {
			t.Errorf("normaliseEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

// Text-entry screens must accept bracketed paste and multi-rune key events.
func TestTextEntryScreensAcceptPaste(t *testing.T) {
	paste := func(s string) tea.KeyMsg {
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s), Paste: true}
	}

	cases := []struct {
		name            string
		screen          screen
		inputMode       string
		key             tea.KeyMsg
		wantQuit        bool
		wantScreen      screen
		wantServerAddr  string
		wantInputBuffer string
	}{
		{
			name:           "server config: paste lands in serverAddr",
			screen:         serverConfigScreen,
			key:            paste("host.example:5201"),
			wantScreen:     serverConfigScreen,
			wantServerAddr: "host.example:5201",
		},
		{
			name:           "server config: multi-rune burst lands in serverAddr",
			screen:         serverConfigScreen,
			key:            runesKey("10.0.0.1"),
			wantScreen:     serverConfigScreen,
			wantServerAddr: "10.0.0.1",
		},
		{
			name:           "server config: line breaks in a paste are dropped",
			screen:         serverConfigScreen,
			key:            paste("host.example:5201\r\n"),
			wantScreen:     serverConfigScreen,
			wantServerAddr: "host.example:5201",
		},
		{
			name:           "server config: pasted q does not quit",
			screen:         serverConfigScreen,
			key:            paste("q"),
			wantScreen:     serverConfigScreen,
			wantServerAddr: "q",
		},
		{
			name:           "server config: space is still typed",
			screen:         serverConfigScreen,
			key:            tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}},
			wantScreen:     serverConfigScreen,
			wantServerAddr: " ",
		},
		{
			name:           "server config: named key is not typed",
			screen:         serverConfigScreen,
			key:            tea.KeyMsg{Type: tea.KeyUp},
			wantScreen:     serverConfigScreen,
			wantServerAddr: "",
		},
		{
			name:           "server config: alt combination is not typed",
			screen:         serverConfigScreen,
			key:            tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}, Alt: true},
			wantScreen:     serverConfigScreen,
			wantServerAddr: "",
		},
		{
			name:            "remote config endpoint: paste lands in inputBuffer",
			screen:          remoteConfigScreen,
			inputMode:       "endpoint",
			key:             paste("https://api.example:5200/"),
			wantScreen:      remoteConfigScreen,
			wantInputBuffer: "https://api.example:5200/",
		},
		{
			name:            "remote config key: paste with tab and newline is cleaned",
			screen:          remoteConfigScreen,
			inputMode:       "key",
			key:             paste("\tsecret-key\n"),
			wantScreen:      remoteConfigScreen,
			wantInputBuffer: "secret-key",
		},
		{
			name:       "remote config: ctrl+c still quits",
			screen:     remoteConfigScreen,
			inputMode:  "endpoint",
			key:        tea.KeyMsg{Type: tea.KeyCtrlC},
			wantQuit:   true,
			wantScreen: remoteConfigScreen,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := bareModel()
			m.currentScreen = tc.screen
			m.inputMode = tc.inputMode
			m.serverAddr = ""
			m.inputBuffer = ""

			got, cmd := press(t, m, tc.key)

			if isQuit(cmd) != tc.wantQuit {
				t.Errorf("quit = %v, want %v", isQuit(cmd), tc.wantQuit)
			}
			if got.currentScreen != tc.wantScreen {
				t.Errorf("screen = %v, want %v", got.currentScreen, tc.wantScreen)
			}
			if got.serverAddr != tc.wantServerAddr {
				t.Errorf("serverAddr = %q, want %q", got.serverAddr, tc.wantServerAddr)
			}
			if got.inputBuffer != tc.wantInputBuffer {
				t.Errorf("inputBuffer = %q, want %q", got.inputBuffer, tc.wantInputBuffer)
			}
		})
	}

	t.Run("pasted endpoint is committed on Enter", func(t *testing.T) {
		m := bareModel()
		m.currentScreen = remoteConfigScreen
		m.inputMode = "endpoint"
		m.inputBuffer = ""

		got, _ := press(t, m, paste("http://api.example:5200"))
		got, _ = press(t, got, tea.KeyMsg{Type: tea.KeyEnter})
		if got.apiEndpoint != "http://api.example:5200" || got.inputMode != "key" {
			t.Errorf("after Enter: apiEndpoint = %q, inputMode = %q; want %q, %q", got.apiEndpoint, got.inputMode, "http://api.example:5200", "key")
		}
	})
}

// Remote API endpoints must normalise trailing slashes and scheme-less
// hosts before constructing request URLs.
func TestRemoteCallsNormaliseEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/test/tcp", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(common.TestResult{Type: common.TCPTest, Size: common.SmallTest})
	})
	mux.HandleFunc("POST /api/test/mtu", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]int{"mtu": 1500})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	endpoints := map[string]string{
		"exact":                  srv.URL,
		"trailing slash":         srv.URL + "/",
		"scheme-less":            strings.TrimPrefix(srv.URL, "http://"),
		"scheme-less with slash": strings.TrimPrefix(srv.URL, "http://") + "/",
		"surrounding whitespace": " " + srv.URL + "/ ",
	}
	for name, endpoint := range endpoints {
		t.Run(name, func(t *testing.T) {
			m := bareModel()
			m.apiEndpoint = endpoint

			result, err := m.callRemoteAPI("/api/test/tcp", map[string]interface{}{"size": "small"})
			if err != nil {
				t.Fatalf("callRemoteAPI(%q): %v", endpoint, err)
			}
			if result == nil || result.Type != common.TCPTest {
				t.Errorf("callRemoteAPI result = %+v, want a TCP result", result)
			}

			mtu, err := m.callRemoteMTU("/api/test/mtu", map[string]interface{}{})
			if err != nil {
				t.Fatalf("callRemoteMTU(%q): %v", endpoint, err)
			}
			if mtu == nil || mtu.MTU != 1500 {
				t.Errorf("callRemoteMTU result = %+v, want MTU 1500", mtu)
			}
		})
	}
}
