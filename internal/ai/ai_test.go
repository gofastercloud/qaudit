package ai

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestSecretsRoundTripPermsAndRedaction(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "qaudit-ai")
	m, err := NewManager(ManagerOptions{
		ConfigDir:       cfgDir,
		DisableKeychain: true,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ctx := context.Background()
	rawKey := "sk-ant-api03-supersecret-9988a1b2"
	shortKey := "short12" // < 8 chars -> hint must be ""

	ap := ProviderAnthropic
	view, err := m.UpdateSettings(ctx, UpdateSettingsRequest{
		ActiveProvider: &ap,
		Provider:       ProviderAnthropic,
		APIKey:         &rawKey,
	})
	if err != nil {
		t.Fatalf("UpdateSettings anthropic: %v", err)
	}
	if view.StorageBackend != "encrypted_file" {
		t.Fatalf("expected encrypted_file backend, got %q", view.StorageBackend)
	}

	// Verify file permissions (0700 dir, 0600 files).
	dirInfo, err := os.Stat(cfgDir)
	if err != nil {
		t.Fatalf("stat cfgDir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("cfgDir perm = %o, want 0700", perm)
	}
	for _, name := range []string{masterKeyFile, secretsEncFile, configFileName} {
		info, err := os.Stat(filepath.Join(cfgDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s perm = %o, want 0600", name, perm)
		}
	}

	// Verify zero raw-key leakage in SettingsView JSON.
	rawJSON, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal SettingsView: %v", err)
	}
	if strings.Contains(string(rawJSON), rawKey) {
		t.Fatalf("raw API key leaked in SettingsView JSON")
	}

	var antView *ProviderView
	for i := range view.Providers {
		if view.Providers[i].ID == ProviderAnthropic {
			antView = &view.Providers[i]
			break
		}
	}
	if antView == nil || !antView.Configured || antView.SecretHint != "sk-...a1b2" {
		t.Fatalf("unexpected anthropic view: %+v", antView)
	}

	// Reload manager from disk to verify AES-256-GCM decryption round-trip.
	m2, err := NewManager(ManagerOptions{
		ConfigDir:       cfgDir,
		DisableKeychain: true,
	})
	if err != nil {
		t.Fatalf("NewManager reload: %v", err)
	}
	view2 := m2.GetSettings(ctx)
	rawJSON2, _ := json.Marshal(view2)
	if strings.Contains(string(rawJSON2), rawKey) {
		t.Fatalf("raw API key leaked after reload")
	}

	// Short secret (<8 chars) must produce empty hint while still Configured=true.
	viewShort, err := m2.UpdateSettings(ctx, UpdateSettingsRequest{
		Provider: ProviderOpenAI,
		APIKey:   &shortKey,
	})
	if err != nil {
		t.Fatalf("UpdateSettings openai short: %v", err)
	}
	for _, p := range viewShort.Providers {
		if p.ID == ProviderOpenAI {
			if !p.Configured || p.SecretHint != "" {
				t.Errorf("expected Configured=true and empty hint for <8 char key, got %+v", p)
			}
		}
	}

	// ClearSecret removes stored key.
	viewCleared, err := m2.UpdateSettings(ctx, UpdateSettingsRequest{
		Provider:    ProviderAnthropic,
		ClearSecret: true,
	})
	if err != nil {
		t.Fatalf("UpdateSettings clear: %v", err)
	}
	for _, p := range viewCleared.Providers {
		if p.ID == ProviderAnthropic && (p.Configured || p.SecretHint != "") {
			t.Errorf("expected anthropic cleared, got %+v", p)
		}
	}
}

func TestEnvVarFallbacks(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-env-12345678")
	t.Setenv("OPENAI_API_KEY", "sk-openai-env-98765432")
	t.Setenv("GEMINI_API_KEY", "AIzaSyEnvKey12345678")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	t.Setenv("AWS_REGION", "us-west-2")

	m, err := NewManager(ManagerOptions{
		ConfigDir:       t.TempDir(),
		DisableKeychain: true,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	view := m.GetSettings(context.Background())
	for _, p := range view.Providers {
		switch p.ID {
		case ProviderAnthropic, ProviderOpenAI, ProviderGemini:
			if !p.Configured || p.SecretSource != "env" {
				t.Errorf("%s: expected configured from env, got %+v", p.ID, p)
			}
		case ProviderBedrock:
			if !p.Configured || p.Region != "us-west-2" || p.AWSAuthMode != "keys" {
				t.Errorf("bedrock: unexpected env fallback view %+v", p)
			}
		}
	}
}

func TestCloudProvidersMockStreamingAndTest(t *testing.T) {
	ctx := context.Background()

	// 1. Anthropic mock
	antSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-ant-test-1234" || r.Header.Get("anthropic-version") != "2023-06-01" {
			http.Error(w, "missing anthropic headers", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/models" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/messages" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n"))
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic\"}}\n\n"))
			_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer antSrv.Close()

	// 2. OpenAI mock
	oaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-oai-test-1234" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/models" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hi \"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"OpenAI\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer oaiSrv.Close()

	// 3. Gemini mock (must receive key in header, NEVER in URL)
	gemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "gem-secret") {
			http.Error(w, "key leaked in URL", http.StatusBadRequest)
			return
		}
		if r.Header.Get("x-goog-api-key") != "gem-secret-1234" {
			http.Error(w, "missing x-goog-api-key", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1beta/models" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"models":[]}`))
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini \"}]}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"OK\"}]}}]}\n\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer gemSrv.Close()

	// 4. Bedrock mock (verifies SigV4 signature & emits EventStream binary frames)
	const awsAK = "AKIAIOSFODNN7EXAMPLE"
	const awsSK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	bedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing sigv4 auth", http.StatusUnauthorized)
			return
		}
		// Re-sign request on server side with same timestamp to verify SigV4 signature!
		amzDate := r.Header.Get("X-Amz-Date")
		parsedTime, err := time.Parse("20060102T150405Z", amzDate)
		if err != nil {
			http.Error(w, "bad X-Amz-Date", http.StatusBadRequest)
			return
		}
		verifyReq := r.Clone(r.Context())
		verifyReq.Header = make(http.Header)
		// Only copy the headers listed in SignedHeaders, matching AWS SigV4 server verification.
		for _, part := range strings.Split(auth, ", ") {
			if after, ok := strings.CutPrefix(part, "SignedHeaders="); ok {
				for _, h := range strings.Split(after, ";") {
					if h == "host" {
						continue
					}
					if vals := r.Header.Values(h); len(vals) > 0 {
						verifyReq.Header[http.CanonicalHeaderKey(h)] = vals
					}
				}
			}
		}
		verifyReq.Host = r.Host
		if err := signAWSV4(verifyReq, body, awsAK, awsSK, "", "us-east-1", "bedrock", parsedTime); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if verifyReq.Header.Get("Authorization") != auth {
			http.Error(w, "sigv4 signature mismatch", http.StatusForbidden)
			return
		}

		if strings.HasSuffix(r.URL.Path, "/converse") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"output":{"message":{"content":[{"text":"pong"}]}}}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/converse-stream") {
			w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
			_, _ = w.Write(buildTestEventStreamFrame("contentBlockDelta", `{"delta":{"text":"Bedrock "}}`))
			_, _ = w.Write(buildTestEventStreamFrame("contentBlockDelta", `{"delta":{"text":"Stream"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer bedSrv.Close()

	m, err := NewManager(ManagerOptions{
		ConfigDir:       t.TempDir(),
		DisableKeychain: true,
		Endpoints: map[ProviderID]string{
			ProviderAnthropic: antSrv.URL,
			ProviderOpenAI:    oaiSrv.URL,
			ProviderGemini:    gemSrv.URL,
			ProviderBedrock:   bedSrv.URL,
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	setKey := func(p ProviderID, k string) {
		if _, err := m.UpdateSettings(ctx, UpdateSettingsRequest{Provider: p, APIKey: &k}); err != nil {
			t.Fatalf("UpdateSettings %s: %v", p, err)
		}
	}
	setKey(ProviderAnthropic, "sk-ant-test-1234")
	setKey(ProviderOpenAI, "sk-oai-test-1234")
	setKey(ProviderGemini, "gem-secret-1234")

	modeKeys := "keys"
	region := "us-east-1"
	ak := awsAK
	sk := awsSK
	if _, err := m.UpdateSettings(ctx, UpdateSettingsRequest{
		Provider:           ProviderBedrock,
		Region:             &region,
		AWSAuthMode:        &modeKeys,
		AWSAccessKeyID:     &ak,
		AWSSecretAccessKey: &sk,
	}); err != nil {
		t.Fatalf("UpdateSettings bedrock: %v", err)
	}

	tests := []struct {
		provider ProviderID
		wantOut  string
	}{
		{ProviderAnthropic, "Hello Anthropic"},
		{ProviderOpenAI, "Hi OpenAI"},
		{ProviderGemini, "Gemini OK"},
		{ProviderBedrock, "Bedrock Stream"},
	}

	for _, tc := range tests {
		res := m.TestConnection(ctx, tc.provider)
		if !res.OK {
			t.Fatalf("TestConnection(%s) failed: %s", tc.provider, res.Message)
		}
		var got strings.Builder
		_, _, err := m.StreamChat(ctx, ChatRequest{
			Provider: tc.provider,
			Messages: []Message{{Role: "user", Content: "analyze"}},
		}, func(delta string) error {
			got.WriteString(delta)
			return nil
		})
		if err != nil {
			t.Fatalf("StreamChat(%s) failed: %v", tc.provider, err)
		}
		if got.String() != tc.wantOut {
			t.Errorf("StreamChat(%s) = %q, want %q", tc.provider, got.String(), tc.wantOut)
		}
	}
}

func TestBedrockAWSProfileMode(t *testing.T) {
	dir := t.TempDir()
	credsPath := filepath.Join(dir, "credentials")
	configPath := filepath.Join(dir, "config")
	if err := os.WriteFile(credsPath, []byte("[myprof]\naws_access_key_id = AKIAPROFILEKEY1234\naws_secret_access_key = ProfileSecretKeyValue123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("[profile myprof]\nregion = eu-central-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credsPath)
	t.Setenv("AWS_CONFIG_FILE", configPath)

	m, err := NewManager(ManagerOptions{
		ConfigDir:       t.TempDir(),
		DisableKeychain: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mode := "profile"
	prof := "myprof"
	view, err := m.UpdateSettings(context.Background(), UpdateSettingsRequest{
		Provider:    ProviderBedrock,
		AWSAuthMode: &mode,
		AWSProfile:  &prof,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range view.Providers {
		if p.ID == ProviderBedrock {
			if !p.Configured || p.AWSAccessKeyHint != "AKIA...1234" {
				t.Errorf("unexpected bedrock profile view: %+v", p)
			}
		}
	}
}

func TestLocalProvidersMockScripts(t *testing.T) {
	binDir := t.TempDir()
	ctx := context.Background()

	// 1. Fake Antigravity ACP binary
	agyScript := filepath.Join(binDir, "agy")
	agySrc := `#!/usr/bin/env bash
if [ "$1" != "acp" ]; then exit 2; fi
while IFS= read -r line; do
  if echo "$line" | grep -q '"method":"initialize"'; then
    echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}'
  elif echo "$line" | grep -q '"method":"session/new"'; then
    echo '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"sess-42"}}'
  elif echo "$line" | grep -q '"method":"session/prompt"'; then
    echo '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ACP "}}}}'
    echo '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Delta"}}}}'
    echo '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}'
    exit 0
  fi
done
`
	writeExecScript(t, agyScript, agySrc)

	// 2. Fake Claude Code CLI
	claudeScript := filepath.Join(binDir, "claude")
	claudeSrc := `#!/usr/bin/env bash
if [ "$1" = "--version" ]; then echo "claude 1.0.0"; exit 0; fi
cat >/dev/null
echo '{"type":"content_block_delta","delta":{"text":"Claude "}}'
echo '{"type":"assistant","message":{"content":[{"type":"text","text":"Code"}]}}'
`
	writeExecScript(t, claudeScript, claudeSrc)

	// 3. Fake Codex CLI
	codexScript := filepath.Join(binDir, "codex")
	codexSrc := `#!/usr/bin/env bash
if [ "$1" = "--version" ]; then echo "codex 0.1.0"; exit 0; fi
cat >/dev/null
echo '{"type":"item.completed","item":{"type":"agent_message","text":"Codex "}}'
echo 'CLI'
`
	writeExecScript(t, codexScript, codexSrc)

	m, err := NewManager(ManagerOptions{
		ConfigDir:       t.TempDir(),
		DisableKeychain: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	for id, path := range map[ProviderID]string{
		ProviderAntigravity: agyScript,
		ProviderClaudeCode:  claudeScript,
		ProviderCodex:       codexScript,
	} {
		p := path
		if _, err := m.UpdateSettings(ctx, UpdateSettingsRequest{
			Provider:   id,
			BinaryPath: &p,
		}); err != nil {
			t.Fatalf("UpdateSettings %s: %v", id, err)
		}
	}

	cases := []struct {
		id   ProviderID
		want string
	}{
		{ProviderAntigravity, "ACP Delta"},
		{ProviderClaudeCode, "Claude Code"},
		{ProviderCodex, "Codex CLI\n"},
	}
	for _, tc := range cases {
		res := m.TestConnection(ctx, tc.id)
		if !res.OK {
			t.Fatalf("TestConnection(%s) failed: %s", tc.id, res.Message)
		}
		var out strings.Builder
		_, _, err := m.StreamChat(ctx, ChatRequest{
			Provider: tc.id,
			Messages: []Message{{Role: "user", Content: "check TLS"}},
		}, func(delta string) error {
			out.WriteString(delta)
			return nil
		})
		if err != nil {
			t.Fatalf("StreamChat(%s) failed: %v", tc.id, err)
		}
		if out.String() != tc.want {
			t.Errorf("StreamChat(%s) = %q, want %q", tc.id, out.String(), tc.want)
		}
	}
}

func TestBuildScanContext(t *testing.T) {
	if got := BuildScanContext(nil); got != "" {
		t.Fatalf("expected empty context for nil scan, got %q", got)
	}

	scan := &model.ScanResult{
		ScanID: "scan-123",
		Target: model.Target{
			FQDN:      "example.com",
			IP:        "93.184.216.34",
			Port:      443,
			Transport: model.TransportTLS,
		},
		Summary: model.ScanSummary{
			TotalFindings: 1,
			MaxSeverity:   model.SeverityHigh,
			BySeverity:    map[model.Severity]int{model.SeverityHigh: 1},
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:  "TLSv1.3",
				NegotiatedCipher:   "TLS_AES_256_GCM_SHA384",
				PQCSupportedGroups: []string{"X25519MLKEM768"},
			},
		},
		Findings: []model.Finding{
			{
				RuleID:      "PQC-001",
				Policy:      "CNSA 2.0",
				Severity:    model.SeverityHigh,
				Title:       "Missing ML-DSA certificate",
				Remediation: "Provision hybrid/ML-DSA leaf",
			},
		},
		Vulnerabilities: []model.VulnFinding{
			{
				CVEID:    "CVE-2024-9999",
				Tier:     model.Tier1WireConfirmed,
				VEXState: "affected",
				CVSSv3:   7.5,
			},
		},
	}

	ctxStr := BuildScanContext(scan)
	if !strings.HasPrefix(ctxStr, "<scan_context>") || !strings.HasSuffix(ctxStr, "</scan_context>") {
		t.Fatalf("missing <scan_context> delimiters: %s", ctxStr)
	}
	if len(ctxStr) > maxScanContextBytes {
		t.Fatalf("scan context exceeded 8KB: %d bytes", len(ctxStr))
	}
	for _, want := range []string{"example.com", "X25519MLKEM768", "PQC-001", "CVE-2024-9999"} {
		if !strings.Contains(ctxStr, want) {
			t.Errorf("scan context missing %q", want)
		}
	}

	sys := SystemPrompt(scan)
	if !strings.Contains(sys, "untrusted wire data") {
		t.Errorf("system prompt missing untrusted data warning")
	}
}

func writeExecScript(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write script %s: %v", path, err)
	}
}

func buildTestEventStreamFrame(eventType, payloadJSON string) []byte {
	var hdr bytes.Buffer
	writeHeader := func(k, v string) {
		hdr.WriteByte(byte(len(k)))
		hdr.WriteString(k)
		hdr.WriteByte(7) // string type
		_ = binary.Write(&hdr, binary.BigEndian, uint16(len(v)))
		hdr.WriteString(v)
	}
	writeHeader(":message-type", "event")
	writeHeader(":event-type", eventType)

	headers := hdr.Bytes()
	payload := []byte(payloadJSON)
	totalLen := uint32(12 + len(headers) + len(payload) + 4)

	var frame bytes.Buffer
	_ = binary.Write(&frame, binary.BigEndian, totalLen)
	_ = binary.Write(&frame, binary.BigEndian, uint32(len(headers)))
	preludeCRC := crc32.ChecksumIEEE(frame.Bytes())
	_ = binary.Write(&frame, binary.BigEndian, preludeCRC)
	frame.Write(headers)
	frame.Write(payload)
	msgCRC := crc32.ChecksumIEEE(frame.Bytes())
	_ = binary.Write(&frame, binary.BigEndian, msgCRC)
	return frame.Bytes()
}

func TestLocalHTTPProvidersMockStreamingAndTest(t *testing.T) {
	t.Setenv("OLLAMA_API_KEY", "")
	t.Setenv("LMSTUDIO_API_KEY", "")

	var sawAuthHeader []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuthHeader = append(sawAuthHeader, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"llama3.2"},{"id":"qwen2.5-coder:7b"}]}`))
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"local \"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	mgr, err := NewManager(ManagerOptions{
		ConfigDir:       t.TempDir(),
		DisableKeychain: true,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Reject invalid base_url scheme.
	badURL := "ftp://127.0.0.1:11434"
	if _, err := mgr.UpdateSettings(context.Background(), UpdateSettingsRequest{
		Provider: ProviderOllama,
		BaseURL:  &badURL,
	}); err == nil {
		t.Fatalf("expected error for invalid base_url scheme")
	}

	for _, id := range []ProviderID{ProviderOllama, ProviderLMStudio} {
		sawAuthHeader = nil
		baseWithSlash := srv.URL + "/"
		view, err := mgr.UpdateSettings(context.Background(), UpdateSettingsRequest{
			ActiveProvider: &id,
			Provider:       id,
			BaseURL:        &baseWithSlash,
		})
		if err != nil {
			t.Fatalf("UpdateSettings(%s): %v", id, err)
		}

		var pv *ProviderView
		for i := range view.Providers {
			if view.Providers[i].ID == id {
				pv = &view.Providers[i]
				break
			}
		}
		if pv == nil {
			t.Fatalf("provider %s missing from SettingsView", id)
		}
		if !pv.Configured || !pv.Available {
			t.Errorf("%s expected configured & available without API key", id)
		}
		if pv.BaseURL != srv.URL {
			t.Errorf("%s BaseURL = %q, want %q (trimmed)", id, pv.BaseURL, srv.URL)
		}

		res := mgr.TestConnection(context.Background(), id)
		if !res.OK {
			t.Fatalf("TestConnection(%s) failed: %s", id, res.Message)
		}
		if len(res.DiscoveredModels) != 2 || res.DiscoveredModels[0] != "llama3.2" {
			t.Errorf("%s DiscoveredModels = %v, want [llama3.2 qwen2.5-coder:7b]", id, res.DiscoveredModels)
		}
		if !strings.Contains(res.Message, "2 models available") {
			t.Errorf("%s Message = %q, want model count", id, res.Message)
		}

		var out strings.Builder
		_, _, err = mgr.StreamChat(context.Background(), ChatRequest{
			Provider: id,
			Messages: []Message{{Role: "user", Content: "check TLS"}},
		}, func(delta string) error {
			out.WriteString(delta)
			return nil
		})
		if err != nil {
			t.Fatalf("StreamChat(%s) without key failed: %v", id, err)
		}
		if out.String() != "local ok" {
			t.Errorf("StreamChat(%s) = %q, want %q", id, out.String(), "local ok")
		}
		for i, auth := range sawAuthHeader {
			if auth != "" {
				t.Errorf("%s request %d unexpectedly sent Authorization=%q when no API key configured", id, i, auth)
			}
		}

		// Now configure optional API key and verify Authorization: Bearer is sent.
		sawAuthHeader = nil
		optKey := "local-token-123456"
		if _, err := mgr.UpdateSettings(context.Background(), UpdateSettingsRequest{
			Provider: id,
			APIKey:   &optKey,
		}); err != nil {
			t.Fatalf("UpdateSettings(%s, api_key): %v", id, err)
		}
		if res := mgr.TestConnection(context.Background(), id); !res.OK {
			t.Fatalf("TestConnection(%s) with key failed: %s", id, res.Message)
		}
		out.Reset()
		if _, _, err := mgr.StreamChat(context.Background(), ChatRequest{
			Provider: id,
			Messages: []Message{{Role: "user", Content: "check TLS"}},
		}, func(delta string) error {
			out.WriteString(delta)
			return nil
		}); err != nil {
			t.Fatalf("StreamChat(%s) with key failed: %v", id, err)
		}
		if len(sawAuthHeader) != 2 || sawAuthHeader[0] != "Bearer "+optKey || sawAuthHeader[1] != "Bearer "+optKey {
			t.Errorf("%s Authorization headers with key = %v, want Bearer %s", id, sawAuthHeader, optKey)
		}
	}
}
