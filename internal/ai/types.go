package ai

import (
	"context"
	"net/http"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// ProviderID identifies a configured cloud or local AI provider.
type ProviderID string

const (
	ProviderAnthropic   ProviderID = "anthropic"
	ProviderOpenAI      ProviderID = "openai"
	ProviderGemini      ProviderID = "gemini"
	ProviderBedrock     ProviderID = "bedrock"
	ProviderOllama      ProviderID = "ollama"
	ProviderLMStudio    ProviderID = "lmstudio"
	ProviderAntigravity ProviderID = "antigravity"
	ProviderClaudeCode  ProviderID = "claude_code"
	ProviderCodex       ProviderID = "codex"
)

// Message represents a single chat turn in a conversation.
type Message struct {
	Role    string `json:"role"` // "user" or "assistant"
	Content string `json:"content"`
}

// ProviderView is the redacted, UI-safe view of a provider's configuration and status.
type ProviderView struct {
	ID               ProviderID `json:"id"`
	Label            string     `json:"label"`
	Kind             string     `json:"kind"` // "cloud", "local", or "local_http"
	Model            string     `json:"model,omitempty"`
	DefaultModel     string     `json:"default_model,omitempty"`
	SuggestedModels  []string   `json:"suggested_models,omitempty"`
	BaseURL          string     `json:"base_url,omitempty"`
	DefaultBaseURL   string     `json:"default_base_url,omitempty"`
	Configured       bool       `json:"configured"`
	SecretHint       string     `json:"secret_hint,omitempty"`
	SecretSource     string     `json:"secret_source,omitempty"` // "keychain", "encrypted_file", "env", "cli", "none"
	Region           string     `json:"region,omitempty"`        // bedrock
	AWSAuthMode      string     `json:"aws_auth_mode,omitempty"` // "api_key", "keys", "profile"
	AWSProfile       string     `json:"aws_profile,omitempty"`
	AWSAccessKeyHint string     `json:"aws_access_key_hint,omitempty"`
	AWSSecretKeyHint string     `json:"aws_secret_key_hint,omitempty"`
	AWSSessionHint   string     `json:"aws_session_hint,omitempty"`
	BinaryPath       string     `json:"binary_path,omitempty"`
	DetectedBinary   string     `json:"detected_binary,omitempty"`
	Available        bool       `json:"available"`
	StatusNote       string     `json:"status_note,omitempty"`
}

// SettingsView is the redacted view of all AI settings returned to API callers.
type SettingsView struct {
	ActiveProvider ProviderID     `json:"active_provider"`
	StorageBackend string         `json:"storage_backend"` // "keychain" or "encrypted_file"
	Providers      []ProviderView `json:"providers"`
}

// UpdateSettingsRequest updates active provider, model, secrets, or local binary paths.
type UpdateSettingsRequest struct {
	ActiveProvider     *ProviderID `json:"active_provider,omitempty"`
	Provider           ProviderID  `json:"provider,omitempty"`
	Model              *string     `json:"model,omitempty"`
	APIKey             *string     `json:"api_key,omitempty"`
	ClearSecret        bool        `json:"clear_secret,omitempty"`
	Region             *string     `json:"region,omitempty"`
	AWSAuthMode        *string     `json:"aws_auth_mode,omitempty"`
	AWSProfile         *string     `json:"aws_profile,omitempty"`
	AWSAccessKeyID     *string     `json:"aws_access_key_id,omitempty"`
	AWSSecretAccessKey *string     `json:"aws_secret_access_key,omitempty"`
	AWSSessionToken    *string     `json:"aws_session_token,omitempty"`
	BinaryPath         *string     `json:"binary_path,omitempty"`
	BaseURL            *string     `json:"base_url,omitempty"`
}

// TestResult reports connectivity and readiness for a single AI provider.
type TestResult struct {
	OK               bool       `json:"ok"`
	Provider         ProviderID `json:"provider"`
	Model            string     `json:"model,omitempty"`
	LatencyMs        int64      `json:"latency_ms"`
	Message          string     `json:"message"`
	DiscoveredModels []string   `json:"discovered_models,omitempty"`
}

// ChatRequest requests a streaming chat completion, optionally grounded in a ScanResult.
type ChatRequest struct {
	Provider ProviderID        `json:"provider,omitempty"`
	ScanID   string            `json:"scan_id,omitempty"`
	Messages []Message         `json:"messages"`
	Scan     *model.ScanResult `json:"-"`
}

// ManagerOptions configures an AI Manager instance.
type ManagerOptions struct {
	ConfigDir       string
	DisableKeychain bool
	HTTPClient      *http.Client
	Endpoints       map[ProviderID]string // optional test override base URLs
}

type providerMeta struct {
	ID              ProviderID
	Label           string
	Kind            string
	DefaultModel    string
	DefaultBaseURL  string
	SuggestedModels []string
	DefaultRegion   string
}

var providerOrder = []ProviderID{
	ProviderAnthropic,
	ProviderOpenAI,
	ProviderGemini,
	ProviderBedrock,
	ProviderOllama,
	ProviderLMStudio,
	ProviderAntigravity,
	ProviderClaudeCode,
	ProviderCodex,
}

var providerCatalog = map[ProviderID]providerMeta{
	ProviderAnthropic: {
		ID:           ProviderAnthropic,
		Label:        "Anthropic",
		Kind:         "cloud",
		DefaultModel: "claude-sonnet-4-20250514",
		SuggestedModels: []string{
			"claude-sonnet-4-20250514",
			"claude-opus-4-20250514",
			"claude-3-5-haiku-20241022",
		},
	},
	ProviderOpenAI: {
		ID:           ProviderOpenAI,
		Label:        "OpenAI",
		Kind:         "cloud",
		DefaultModel: "gpt-4.1-mini",
		SuggestedModels: []string{
			"gpt-4.1-mini",
			"gpt-4.1",
			"o4-mini",
		},
	},
	ProviderGemini: {
		ID:           ProviderGemini,
		Label:        "Google Gemini",
		Kind:         "cloud",
		DefaultModel: "gemini-2.5-flash",
		SuggestedModels: []string{
			"gemini-2.5-flash",
			"gemini-2.5-pro",
		},
	},
	ProviderBedrock: {
		ID:            ProviderBedrock,
		Label:         "AWS Bedrock",
		Kind:          "cloud",
		DefaultModel:  "us.anthropic.claude-sonnet-4-20250514-v1:0",
		DefaultRegion: "us-east-1",
		SuggestedModels: []string{
			"us.anthropic.claude-sonnet-4-20250514-v1:0",
			"us.anthropic.claude-3-5-haiku-20241022-v1:0",
			"us.amazon.nova-pro-v1:0",
		},
	},
	ProviderOllama: {
		ID:             ProviderOllama,
		Label:          "Ollama (Local)",
		Kind:           "local_http",
		DefaultBaseURL: "http://127.0.0.1:11434",
		DefaultModel:   "llama3.2",
		SuggestedModels: []string{
			"llama3.2",
			"qwen2.5-coder:7b",
			"deepseek-r1:8b",
			"mistral",
		},
	},
	ProviderLMStudio: {
		ID:             ProviderLMStudio,
		Label:          "LM Studio (Local)",
		Kind:           "local_http",
		DefaultBaseURL: "http://127.0.0.1:1234",
		DefaultModel:   "local-model",
		SuggestedModels: []string{
			"local-model",
			"qwen2.5-coder-7b-instruct",
			"meta-llama-3.1-8b-instruct",
		},
	},
	ProviderAntigravity: {
		ID:    ProviderAntigravity,
		Label: "Antigravity (ACP)",
		Kind:  "local",
	},
	ProviderClaudeCode: {
		ID:    ProviderClaudeCode,
		Label: "Claude Code CLI",
		Kind:  "local",
	},
	ProviderCodex: {
		ID:    ProviderCodex,
		Label: "OpenAI Codex CLI",
		Kind:  "local",
	},
}

// isValidProvider reports whether id is a recognized ProviderID.
func isValidProvider(id ProviderID) bool {
	_, ok := providerCatalog[id]
	return ok
}

// MaskSecret returns a redacted hint for a secret, or "" if fewer than 8 chars.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) < 8 {
		return ""
	}
	suffix := s[len(s)-4:]
	switch {
	case strings.HasPrefix(s, "sk-"):
		return "sk-..." + suffix
	case strings.HasPrefix(s, "AKIA") || strings.HasPrefix(s, "ASIA"):
		return s[:4] + "..." + suffix
	default:
		return "••••" + suffix
	}
}

// Ensure context is referenced so callers see exact signature compatibility.
var _ context.Context
