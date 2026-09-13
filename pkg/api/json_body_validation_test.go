package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeJSONBodyRejectsAmbiguousOrTrailingInput(t *testing.T) {
	for _, body := range []string{
		`{"server_addr":"one","server-addr":"two"}`,
		`{} {}`,
		`{} trailing data`,
		`null`,
		`{}` + strings.Repeat(" ", maxRequestBodyBytes),
	} {
		t.Run(body[:min(len(body), 60)], func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/test/tcp", strings.NewReader(body))
			var params struct {
				ServerAddr string `json:"server_addr"`
			}
			if err := decodeJSONBody(httptest.NewRecorder(), req, &params); err == nil {
				t.Fatal("ambiguous or invalid request body accepted")
			}
		})
	}
}
