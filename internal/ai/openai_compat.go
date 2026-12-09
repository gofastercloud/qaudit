package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func localHTTPBaseURL(id ProviderID, pc providerConfig, endpoint string) string {
	if endpoint != "" {
		return strings.TrimRight(endpoint, "/")
	}
	if base := strings.TrimRight(strings.TrimSpace(pc.BaseURL), "/"); base != "" {
		return base
	}
	return providerCatalog[id].DefaultBaseURL
}

func localHTTPV1Base(baseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(base, "/v1") {
		return base
	}
	return base + "/v1"
}

func resolveLocalHTTPAPIKey(id ProviderID, stored map[string]string, backend string) (string, string) {
	switch id {
	case ProviderOllama:
		return resolveAPIKey(stored, backend, secretOllamaAPIKey, "OLLAMA_API_KEY")
	case ProviderLMStudio:
		return resolveAPIKey(stored, backend, secretLMStudioAPIKey, "LMSTUDIO_API_KEY")
	default:
		return "", "none"
	}
}

func (m *Manager) testLocalHTTPConnection(ctx context.Context, id ProviderID, pc providerConfig, endpoint string, start time.Time) TestResult {
	modelName := effectiveModel(id, pc)
	stored, err := m.secrets.Load(ctx)
	if err != nil {
		stored = map[string]string{}
	}
	key, _ := resolveLocalHTTPAPIKey(id, stored, m.secrets.Backend())

	modelsURL := localHTTPV1Base(localHTTPBaseURL(id, pc, endpoint)) + "/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, modelsURL, nil)
	if err != nil {
		return failTest(id, modelName, start, err.Error())
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return failTest(id, modelName, start, err.Error())
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		return failTest(id, modelName, start, msg)
	}

	var modelsResp struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	var discovered []string
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if len(body) > 0 && json.Unmarshal(body, &modelsResp) == nil {
		for _, item := range modelsResp.Data {
			if trimmed := strings.TrimSpace(item.ID); trimmed != "" {
				discovered = append(discovered, trimmed)
			}
		}
	}

	msg := "connected"
	switch len(discovered) {
	case 0:
		msg = "connected (0 models available)"
	case 1:
		msg = "connected (1 model available)"
	default:
		msg = fmt.Sprintf("connected (%d models available)", len(discovered))
	}

	return TestResult{
		OK:               true,
		Provider:         id,
		Model:            modelName,
		LatencyMs:        time.Since(start).Milliseconds(),
		Message:          msg,
		DiscoveredModels: discovered,
	}
}

func (m *Manager) streamLocalHTTPChat(ctx context.Context, id ProviderID, pc providerConfig, endpoint string, req ChatRequest, onDelta func(string) error) (ProviderID, string, error) {
	modelName := effectiveModel(id, pc)
	stored, err := m.secrets.Load(ctx)
	if err != nil {
		stored = map[string]string{}
	}
	key, _ := resolveLocalHTTPAPIKey(id, stored, m.secrets.Backend())
	baseURL := localHTTPBaseURL(id, pc, endpoint)
	sysPrompt := SystemPrompt(req.Scan)
	err = m.streamOpenAI(ctx, baseURL, key, modelName, sysPrompt, req.Messages, onDelta)
	return id, modelName, err
}
