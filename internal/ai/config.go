package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const configFileName = "ai-config.json"

type providerConfig struct {
	Model       string `json:"model,omitempty"`
	Region      string `json:"region,omitempty"`
	AWSAuthMode string `json:"aws_auth_mode,omitempty"`
	AWSProfile  string `json:"aws_profile,omitempty"`
	BinaryPath  string `json:"binary_path,omitempty"`
	BaseURL     string `json:"base_url,omitempty"`
}

type aiConfig struct {
	ActiveProvider ProviderID                    `json:"active_provider"`
	Providers      map[ProviderID]providerConfig `json:"providers,omitempty"`
}

// Manager coordinates AI provider configuration, secret storage, connectivity
// testing, and streaming chat completions.
type Manager struct {
	mu         sync.RWMutex
	configDir  string
	configPath string
	secrets    *secretStore
	httpClient *http.Client
	endpoints  map[ProviderID]string
	cfg        aiConfig
}

func defaultConfigDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "qaudit")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "qaudit")
	}
	return filepath.Join(os.TempDir(), "qaudit")
}

// NewManager creates a Manager configured with opts.
func NewManager(opts ManagerOptions) (*Manager, error) {
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		cfgDir = defaultConfigDir()
	}

	store, err := newSecretStore(cfgDir, opts.DisableKeychain)
	if err != nil {
		return nil, err
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}

	endpoints := make(map[ProviderID]string, len(opts.Endpoints))
	for k, v := range opts.Endpoints {
		endpoints[k] = strings.TrimRight(strings.TrimSpace(v), "/")
	}

	m := &Manager{
		configDir:  cfgDir,
		configPath: filepath.Join(cfgDir, configFileName),
		secrets:    store,
		httpClient: client,
		endpoints:  endpoints,
		cfg: aiConfig{
			ActiveProvider: ProviderAnthropic,
			Providers:      make(map[ProviderID]providerConfig),
		},
	}

	if err := m.loadConfig(); err != nil {
		return nil, err
	}
	return m, nil
}

// NewDefaultManager creates a Manager using default ~/.config/qaudit paths.
func NewDefaultManager() *Manager {
	m, err := NewManager(ManagerOptions{})
	if err != nil {
		// Fall back to a temp-dir manager if home directory is not writable.
		fallbackDir := filepath.Join(os.TempDir(), "qaudit-ai")
		m, _ = NewManager(ManagerOptions{
			ConfigDir:       fallbackDir,
			DisableKeychain: true,
		})
	}
	return m
}

func (m *Manager) loadConfig() error {
	data, err := os.ReadFile(m.configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read ai config: %w", err)
	}
	var loaded aiConfig
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("parse ai config: %w", err)
	}
	if loaded.Providers == nil {
		loaded.Providers = make(map[ProviderID]providerConfig)
	}
	if !isValidProvider(loaded.ActiveProvider) {
		loaded.ActiveProvider = ProviderAnthropic
	}
	m.cfg = loaded
	return nil
}

func (m *Manager) saveConfigLocked() error {
	if m.cfg.Providers == nil {
		m.cfg.Providers = make(map[ProviderID]providerConfig)
	}
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(m.configPath, data, 0o600)
}

// GetSettings returns the redacted, UI-safe view of all AI providers.
func (m *Manager) GetSettings(ctx context.Context) SettingsView {
	m.mu.RLock()
	cfgCopy := m.cloneConfigLocked()
	m.mu.RUnlock()

	stored, err := m.secrets.Load(ctx)
	if err != nil {
		stored = map[string]string{}
	}

	backend := m.secrets.Backend()
	providers := make([]ProviderView, 0, len(providerOrder))
	for _, id := range providerOrder {
		meta := providerCatalog[id]
		pc := cfgCopy.Providers[id]
		providers = append(providers, buildProviderView(meta, pc, stored, backend))
	}

	active := cfgCopy.ActiveProvider
	if !isValidProvider(active) {
		active = ProviderAnthropic
	}

	return SettingsView{
		ActiveProvider: active,
		StorageBackend: backend,
		Providers:      providers,
	}
}

func (m *Manager) cloneConfigLocked() aiConfig {
	out := aiConfig{
		ActiveProvider: m.cfg.ActiveProvider,
		Providers:      make(map[ProviderID]providerConfig, len(m.cfg.Providers)),
	}
	for k, v := range m.cfg.Providers {
		out.Providers[k] = v
	}
	return out
}

func buildProviderView(meta providerMeta, pc providerConfig, stored map[string]string, backend string) ProviderView {
	view := ProviderView{
		ID:              meta.ID,
		Label:           meta.Label,
		Kind:            meta.Kind,
		Model:           pc.Model,
		DefaultModel:    meta.DefaultModel,
		SuggestedModels: append([]string(nil), meta.SuggestedModels...),
		SecretSource:    "none",
	}

	if meta.Kind == "local" {
		view.BinaryPath = pc.BinaryPath
		detected, ok, note := detectLocalBinary(meta.ID, pc.BinaryPath)
		view.DetectedBinary = detected
		view.Available = ok
		view.Configured = ok
		view.StatusNote = note
		if ok {
			view.SecretSource = "cli"
		}
		return view
	}

	if meta.Kind == "local_http" {
		view.DefaultBaseURL = meta.DefaultBaseURL
		view.BaseURL = pc.BaseURL
		effectiveBase := localHTTPBaseURL(meta.ID, pc, "")
		key, src := resolveLocalHTTPAPIKey(meta.ID, stored, backend)
		view.SecretSource = src
		view.SecretHint = MaskSecret(key)
		view.Configured = true
		view.Available = true
		authNote := "no API key"
		if key != "" {
			authNote = "API key configured"
		}
		view.StatusNote = fmt.Sprintf("Endpoint: %s (%s)", localHTTPV1Base(effectiveBase), authNote)
		return view
	}

	switch meta.ID {
	case ProviderAnthropic:
		key, src := resolveAPIKey(stored, backend, secretAnthropicAPIKey, "ANTHROPIC_API_KEY")
		view.SecretSource = src
		view.Configured = key != ""
		view.Available = view.Configured
		view.SecretHint = MaskSecret(key)
	case ProviderOpenAI:
		key, src := resolveAPIKey(stored, backend, secretOpenAIAPIKey, "OPENAI_API_KEY")
		view.SecretSource = src
		view.Configured = key != ""
		view.Available = view.Configured
		view.SecretHint = MaskSecret(key)
	case ProviderGemini:
		key, src := resolveAPIKey(stored, backend, secretGeminiAPIKey, "GEMINI_API_KEY", "GOOGLE_API_KEY")
		view.SecretSource = src
		view.Configured = key != ""
		view.Available = view.Configured
		view.SecretHint = MaskSecret(key)
	case ProviderBedrock:
		region := strings.TrimSpace(pc.Region)
		if region == "" {
			region = firstNonEmptyEnv("AWS_REGION", "AWS_DEFAULT_REGION")
		}
		if region == "" {
			region = meta.DefaultRegion
		}
		view.Region = region
		view.AWSProfile = pc.AWSProfile

		bearer, bearerSrc := resolveAPIKey(stored, backend, secretBedrockAPIKey, "AWS_BEARER_TOKEN_BEDROCK")
		ak, akSrc := resolveAPIKey(stored, backend, secretBedrockAccessKey, "AWS_ACCESS_KEY_ID")
		sk, skSrc := resolveAPIKey(stored, backend, secretBedrockSecretKey, "AWS_SECRET_ACCESS_KEY")
		st, _ := resolveAPIKey(stored, backend, secretBedrockSessionTok, "AWS_SESSION_TOKEN")

		mode := strings.TrimSpace(pc.AWSAuthMode)
		if mode == "" {
			switch {
			case bearer != "":
				mode = "api_key"
			case ak != "" && sk != "":
				mode = "keys"
			case pc.AWSProfile != "":
				mode = "profile"
			default:
				mode = "api_key"
			}
		}
		view.AWSAuthMode = mode
		view.SecretHint = MaskSecret(bearer)
		view.AWSAccessKeyHint = MaskSecret(ak)
		view.AWSSecretKeyHint = MaskSecret(sk)
		view.AWSSessionHint = MaskSecret(st)

		switch mode {
		case "api_key":
			view.SecretSource = bearerSrc
			view.Configured = bearer != ""
		case "keys":
			if ak != "" && sk != "" {
				if akSrc == backend || skSrc == backend {
					view.SecretSource = backend
				} else {
					view.SecretSource = "env"
				}
				view.Configured = true
			}
		case "profile":
			pAK, pSK, _, _, err := readAWSProfile(pc.AWSProfile)
			if err == nil && pAK != "" && pSK != "" {
				view.SecretSource = "env"
				view.Configured = true
				view.AWSAccessKeyHint = MaskSecret(pAK)
				view.AWSSecretKeyHint = MaskSecret(pSK)
			} else if err != nil {
				view.StatusNote = err.Error()
			}
		}
		view.Available = view.Configured
	}

	return view
}

// UpdateSettings updates provider configuration and/or stored secrets, returning the redacted SettingsView.
func (m *Manager) UpdateSettings(ctx context.Context, req UpdateSettingsRequest) (SettingsView, error) {
	if req.ActiveProvider != nil && !isValidProvider(*req.ActiveProvider) {
		return SettingsView{}, fmt.Errorf("unknown active_provider %q", *req.ActiveProvider)
	}
	if req.Provider != "" && !isValidProvider(req.Provider) {
		return SettingsView{}, fmt.Errorf("unknown provider %q", req.Provider)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if req.ActiveProvider != nil {
		m.cfg.ActiveProvider = *req.ActiveProvider
	}

	target := req.Provider
	if target != "" {
		pc := m.cfg.Providers[target]
		if req.Model != nil {
			pc.Model = strings.TrimSpace(*req.Model)
		}
		if req.Region != nil {
			pc.Region = strings.TrimSpace(*req.Region)
		}
		if req.AWSAuthMode != nil {
			mode := strings.TrimSpace(*req.AWSAuthMode)
			switch mode {
			case "", "api_key", "keys", "profile":
				pc.AWSAuthMode = mode
			default:
				return SettingsView{}, fmt.Errorf("invalid aws_auth_mode %q", mode)
			}
		}
		if req.AWSProfile != nil {
			pc.AWSProfile = strings.TrimSpace(*req.AWSProfile)
		}
		if req.BinaryPath != nil {
			pc.BinaryPath = strings.TrimSpace(*req.BinaryPath)
		}
		if req.BaseURL != nil {
			normalized, err := validateLocalBaseURL(*req.BaseURL)
			if err != nil {
				return SettingsView{}, err
			}
			pc.BaseURL = normalized
		}
		m.cfg.Providers[target] = pc

		needSecretUpdate := req.ClearSecret ||
			req.APIKey != nil ||
			req.AWSAccessKeyID != nil ||
			req.AWSSecretAccessKey != nil ||
			req.AWSSessionToken != nil

		if needSecretUpdate {
			stored, err := m.secrets.Load(ctx)
			if err != nil {
				stored = map[string]string{}
			}
			if req.ClearSecret {
				clearProviderSecrets(stored, target)
			}
			if req.APIKey != nil {
				setOrDeleteSecret(stored, apiKeySlot(target), *req.APIKey)
			}
			if target == ProviderBedrock {
				if req.AWSAccessKeyID != nil {
					setOrDeleteSecret(stored, secretBedrockAccessKey, *req.AWSAccessKeyID)
				}
				if req.AWSSecretAccessKey != nil {
					setOrDeleteSecret(stored, secretBedrockSecretKey, *req.AWSSecretAccessKey)
				}
				if req.AWSSessionToken != nil {
					setOrDeleteSecret(stored, secretBedrockSessionTok, *req.AWSSessionToken)
				}
			}
			if err := m.secrets.Save(ctx, stored); err != nil {
				return SettingsView{}, fmt.Errorf("save secrets: %w", err)
			}
		}
	}

	if err := m.saveConfigLocked(); err != nil {
		return SettingsView{}, fmt.Errorf("save config: %w", err)
	}

	// Build SettingsView without re-acquiring m.mu.
	stored, err := m.secrets.Load(ctx)
	if err != nil {
		stored = map[string]string{}
	}
	backend := m.secrets.Backend()
	providers := make([]ProviderView, 0, len(providerOrder))
	for _, id := range providerOrder {
		meta := providerCatalog[id]
		pc := m.cfg.Providers[id]
		providers = append(providers, buildProviderView(meta, pc, stored, backend))
	}
	return SettingsView{
		ActiveProvider: m.cfg.ActiveProvider,
		StorageBackend: backend,
		Providers:      providers,
	}, nil
}

func apiKeySlot(id ProviderID) string {
	switch id {
	case ProviderAnthropic:
		return secretAnthropicAPIKey
	case ProviderOpenAI:
		return secretOpenAIAPIKey
	case ProviderGemini:
		return secretGeminiAPIKey
	case ProviderBedrock:
		return secretBedrockAPIKey
	case ProviderOllama:
		return secretOllamaAPIKey
	case ProviderLMStudio:
		return secretLMStudioAPIKey
	default:
		return ""
	}
}

func clearProviderSecrets(stored map[string]string, id ProviderID) {
	if slot := apiKeySlot(id); slot != "" {
		delete(stored, slot)
	}
	if id == ProviderBedrock {
		delete(stored, secretBedrockAccessKey)
		delete(stored, secretBedrockSecretKey)
		delete(stored, secretBedrockSessionTok)
	}
}

func setOrDeleteSecret(stored map[string]string, key, val string) {
	if key == "" {
		return
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		delete(stored, key)
		return
	}
	stored[key] = trimmed
}

func (m *Manager) resolveProvider(id ProviderID) (ProviderID, providerConfig, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if id == "" {
		id = m.cfg.ActiveProvider
	}
	if !isValidProvider(id) {
		return "", providerConfig{}, "", fmt.Errorf("unknown provider %q", id)
	}
	pc := m.cfg.Providers[id]
	endpoint := m.endpoints[id]
	return id, pc, endpoint, nil
}

// TestConnection verifies credentials or local binary availability for provider.
func (m *Manager) TestConnection(ctx context.Context, provider ProviderID) TestResult {
	start := time.Now()
	id, pc, endpoint, err := m.resolveProvider(provider)
	if err != nil {
		return TestResult{
			OK:        false,
			Provider:  provider,
			LatencyMs: time.Since(start).Milliseconds(),
			Message:   err.Error(),
		}
	}

	meta := providerCatalog[id]
	switch meta.Kind {
	case "local":
		return m.testLocalConnection(ctx, id, pc, start)
	case "local_http":
		return m.testLocalHTTPConnection(ctx, id, pc, endpoint, start)
	default:
		return m.testCloudConnection(ctx, id, pc, endpoint, start)
	}
}

// StreamChat streams assistant response deltas for req via onDelta, returning
// the resolved ProviderID and model name used.
func (m *Manager) StreamChat(ctx context.Context, req ChatRequest, onDelta func(text string) error) (ProviderID, string, error) {
	if onDelta == nil {
		return "", "", errors.New("onDelta callback is required")
	}
	if len(req.Messages) == 0 {
		return "", "", errors.New("at least one message is required")
	}

	id, pc, endpoint, err := m.resolveProvider(req.Provider)
	if err != nil {
		return "", "", err
	}

	meta := providerCatalog[id]
	switch meta.Kind {
	case "local":
		return m.streamLocalChat(ctx, id, pc, req, onDelta)
	case "local_http":
		return m.streamLocalHTTPChat(ctx, id, pc, endpoint, req, onDelta)
	default:
		return m.streamCloudChat(ctx, id, pc, endpoint, req, onDelta)
	}
}

func validateLocalBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid base_url %q: %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("invalid base_url %q: scheme must be http or https", raw)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("invalid base_url %q: host is required", raw)
	}
	return trimmed, nil
}
