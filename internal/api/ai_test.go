package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofastercloud/qaudit/internal/ai"
	"github.com/gofastercloud/qaudit/pkg/model"
)

func startMockOpenAIServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer sk-test-valid-123456" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid api key"}}`))
			return
		}

		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if stream, _ := req["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"TLS 1.3 \"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"looks good.\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"ok"}}],"data":[{"id":"gpt-4o"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func startMockAnthropicServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-ant-valid-9999" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if stream, _ := req["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic mock\"}}\n\n")
			_, _ = fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"msg_1","content":[{"type":"text","text":"ok"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestAIServer(t *testing.T, openAIURL, anthropicURL string) (*Server, http.Handler) {
	t.Helper()
	mgr, err := ai.NewManager(ai.ManagerOptions{
		ConfigDir:       t.TempDir(),
		DisableKeychain: true,
		Endpoints: map[ai.ProviderID]string{
			ai.ProviderOpenAI:    openAIURL,
			ai.ProviderAnthropic: anthropicURL,
		},
	})
	if err != nil {
		t.Fatalf("ai.NewManager: %v", err)
	}
	srv := NewServer("test-ai", nil, nil)
	srv.AIManager = mgr
	t.Cleanup(srv.Close)
	return srv, srv.Handler()
}

func TestAISettingsGetAndPut(t *testing.T) {
	openAISrv := startMockOpenAIServer(t)
	anthropicSrv := startMockAnthropicServer(t)
	_, h := newTestAIServer(t, openAISrv.URL, anthropicSrv.URL)

	// 1. GET /api/v1/ai/settings returns all 7 providers and no secrets.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ai/settings", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ai/settings status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var view struct {
		ActiveProvider string `json:"active_provider"`
		Providers      []struct {
			ID         string `json:"id"`
			Configured bool   `json:"configured"`
			SecretHint string `json:"secret_hint"`
		} `json:"providers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode GET settings: %v", err)
	}
	if len(view.Providers) != 7 {
		t.Fatalf("expected 7 providers, got %d", len(view.Providers))
	}

	// 2. PUT /api/v1/ai/settings saves key & model and returns masked secret_hint.
	rawSecret := "sk-test-valid-123456"
	putBody, _ := json.Marshal(map[string]any{
		"active_provider": "openai",
		"provider":        "openai",
		"model":           "gpt-4o",
		"api_key":         rawSecret,
	})
	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/ai/settings", bytes.NewReader(putBody))
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/ai/settings status = %d, body = %s", putRec.Code, putRec.Body.String())
	}
	if strings.Contains(putRec.Body.String(), rawSecret) {
		t.Fatalf("PUT response leaked raw secret: %s", putRec.Body.String())
	}

	if err := json.Unmarshal(putRec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode PUT settings: %v", err)
	}
	if view.ActiveProvider != "openai" {
		t.Fatalf("expected active_provider openai, got %q", view.ActiveProvider)
	}
	var foundOpenAI bool
	for _, p := range view.Providers {
		if p.ID == "openai" {
			foundOpenAI = true
			if !p.Configured {
				t.Fatalf("expected openai configured=true")
			}
			if p.SecretHint == "" || p.SecretHint == rawSecret {
				t.Fatalf("expected masked secret_hint, got %q", p.SecretHint)
			}
		}
	}
	if !foundOpenAI {
		t.Fatalf("openai provider missing from settings response")
	}

	// 3. PUT invalid JSON returns 400.
	badReq := httptest.NewRequest(http.MethodPut, "/api/v1/ai/settings", strings.NewReader("{bad"))
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad JSON, got %d", badRec.Code)
	}
}

func TestAITestConnection(t *testing.T) {
	openAISrv := startMockOpenAIServer(t)
	anthropicSrv := startMockAnthropicServer(t)
	_, h := newTestAIServer(t, openAISrv.URL, anthropicSrv.URL)

	// Configure valid OpenAI key.
	putBody, _ := json.Marshal(map[string]any{
		"active_provider": "openai",
		"provider":        "openai",
		"model":           "gpt-4o",
		"api_key":         "sk-test-valid-123456",
	})
	putReq := httptest.NewRequest(http.MethodPut, "/api/v1/ai/settings", bytes.NewReader(putBody))
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT settings status = %d", putRec.Code)
	}

	// Empty body tests active provider and succeeds.
	testReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/test", nil)
	testRec := httptest.NewRecorder()
	h.ServeHTTP(testRec, testReq)
	if testRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/ai/test status = %d, body = %s", testRec.Code, testRec.Body.String())
	}
	var res struct {
		OK       bool   `json:"ok"`
		Provider string `json:"provider"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal(testRec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode test result: %v", err)
	}
	if !res.OK || res.Provider != "openai" {
		t.Fatalf("expected ok=true provider=openai, got %+v", res)
	}

	// Update to invalid key -> test returns ok=false.
	badKeyBody, _ := json.Marshal(map[string]any{
		"provider": "openai",
		"api_key":  "sk-bad",
	})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/api/v1/ai/settings", bytes.NewReader(badKeyBody)))

	failReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/test", strings.NewReader(`{"provider":"openai"}`))
	failRec := httptest.NewRecorder()
	h.ServeHTTP(failRec, failReq)
	if failRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/ai/test fail-case status = %d", failRec.Code)
	}
	if err := json.Unmarshal(failRec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode fail test result: %v", err)
	}
	if res.OK {
		t.Fatalf("expected ok=false for invalid key, got %+v", res)
	}
}

func TestAIChatSSEAndValidation(t *testing.T) {
	openAISrv := startMockOpenAIServer(t)
	anthropicSrv := startMockAnthropicServer(t)
	srv, h := newTestAIServer(t, openAISrv.URL, anthropicSrv.URL)

	// Configure valid OpenAI key.
	putBody, _ := json.Marshal(map[string]any{
		"active_provider": "openai",
		"provider":        "openai",
		"model":           "gpt-4o",
		"api_key":         "sk-test-valid-123456",
	})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/api/v1/ai/settings", bytes.NewReader(putBody)))

	// 1. Empty messages -> 400.
	emptyReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/chat", strings.NewReader(`{"messages":[]}`))
	emptyRec := httptest.NewRecorder()
	h.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty messages, got %d", emptyRec.Code)
	}

	// 2. Unknown scan_id -> 404.
	unknownReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/chat", strings.NewReader(`{"scan_id":"does-not-exist","messages":[{"role":"user","content":"hi"}]}`))
	unknownRec := httptest.NewRecorder()
	h.ServeHTTP(unknownRec, unknownReq)
	if unknownRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown scan_id, got %d", unknownRec.Code)
	}

	// 3. Stored scan_id -> streams delta + done SSE events.
	srv.saveResult(model.ScanResult{
		ScanID: "scan-ai-1",
		Target: model.Target{FQDN: "example.com", Port: 443},
		Summary: model.ScanSummary{
			TotalFindings: 1,
			MaxSeverity:   "HIGH",
		},
	})

	chatReq := httptest.NewRequest(http.MethodPost, "/api/v1/ai/chat", strings.NewReader(`{"scan_id":"scan-ai-1","messages":[{"role":"user","content":"Summarize findings"}]}`))
	chatRec := httptest.NewRecorder()
	h.ServeHTTP(chatRec, chatReq)
	if chatRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/ai/chat status = %d, body = %s", chatRec.Code, chatRec.Body.String())
	}
	if ct := chatRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	var deltas []string
	var sawDone bool
	var sawError bool
	scanner := bufio.NewScanner(bytes.NewReader(chatRec.Body.Bytes()))
	var curEvent string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			curEvent = strings.TrimPrefix(line, "event: ")
		} else if strings.HasPrefix(line, "data: ") {
			data := strings.TrimPrefix(line, "data: ")
			switch curEvent {
			case "delta":
				var p struct {
					Text string `json:"text"`
				}
				if err := json.Unmarshal([]byte(data), &p); err == nil {
					deltas = append(deltas, p.Text)
				}
			case "done":
				sawDone = true
			case "error":
				sawError = true
			}
		}
	}
	if sawError {
		t.Fatalf("unexpected SSE error event in body: %s", chatRec.Body.String())
	}
	if len(deltas) == 0 || !sawDone {
		t.Fatalf("expected delta and done SSE events, got deltas=%v sawDone=%v body=%s", deltas, sawDone, chatRec.Body.String())
	}
}
