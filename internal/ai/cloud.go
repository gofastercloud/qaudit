package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func cloudBaseURL(id ProviderID, endpoint, region string) string {
	if endpoint != "" {
		return strings.TrimRight(endpoint, "/")
	}
	switch id {
	case ProviderAnthropic:
		return "https://api.anthropic.com"
	case ProviderOpenAI:
		return "https://api.openai.com"
	case ProviderGemini:
		return "https://generativelanguage.googleapis.com"
	case ProviderBedrock:
		if region == "" {
			region = "us-east-1"
		}
		return fmt.Sprintf("https://bedrock-runtime.%s.amazonaws.com", region)
	default:
		return ""
	}
}

func effectiveModel(id ProviderID, pc providerConfig) string {
	if strings.TrimSpace(pc.Model) != "" {
		return strings.TrimSpace(pc.Model)
	}
	return providerCatalog[id].DefaultModel
}

func (m *Manager) testCloudConnection(ctx context.Context, id ProviderID, pc providerConfig, endpoint string, start time.Time) TestResult {
	modelName := effectiveModel(id, pc)
	stored, err := m.secrets.Load(ctx)
	if err != nil {
		stored = map[string]string{}
	}
	backend := m.secrets.Backend()

	switch id {
	case ProviderAnthropic:
		key, _ := resolveAPIKey(stored, backend, secretAnthropicAPIKey, "ANTHROPIC_API_KEY")
		if key == "" {
			return failTest(id, modelName, start, "Anthropic API key is not configured")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cloudBaseURL(id, endpoint, "")+"/v1/models", nil)
		if err != nil {
			return failTest(id, modelName, start, err.Error())
		}
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
		return m.doTestHTTP(req, id, modelName, start)

	case ProviderOpenAI:
		key, _ := resolveAPIKey(stored, backend, secretOpenAIAPIKey, "OPENAI_API_KEY")
		if key == "" {
			return failTest(id, modelName, start, "OpenAI API key is not configured")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cloudBaseURL(id, endpoint, "")+"/v1/models", nil)
		if err != nil {
			return failTest(id, modelName, start, err.Error())
		}
		req.Header.Set("Authorization", "Bearer "+key)
		return m.doTestHTTP(req, id, modelName, start)

	case ProviderGemini:
		key, _ := resolveAPIKey(stored, backend, secretGeminiAPIKey, "GEMINI_API_KEY", "GOOGLE_API_KEY")
		if key == "" {
			return failTest(id, modelName, start, "Gemini API key is not configured")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cloudBaseURL(id, endpoint, "")+"/v1beta/models", nil)
		if err != nil {
			return failTest(id, modelName, start, err.Error())
		}
		req.Header.Set("x-goog-api-key", key)
		return m.doTestHTTP(req, id, modelName, start)

	case ProviderBedrock:
		auth, err := resolveBedrockAuth(pc, stored, backend)
		if err != nil {
			return failTest(id, modelName, start, err.Error())
		}
		body, _ := json.Marshal(map[string]any{
			"messages": []map[string]any{
				{
					"role":    "user",
					"content": []map[string]string{{"text": "ping"}},
				},
			},
			"inferenceConfig": map[string]int{"maxTokens": 1},
		})
		u := fmt.Sprintf("%s/model/%s/converse", cloudBaseURL(id, endpoint, auth.region), url.PathEscape(modelName))
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
		if err != nil {
			return failTest(id, modelName, start, err.Error())
		}
		req.Header.Set("Content-Type", "application/json")
		if err := applyBedrockAuth(req, body, auth); err != nil {
			return failTest(id, modelName, start, err.Error())
		}
		return m.doTestHTTP(req, id, modelName, start)
	}

	return failTest(id, modelName, start, "unsupported cloud provider")
}

func (m *Manager) doTestHTTP(req *http.Request, id ProviderID, modelName string, start time.Time) TestResult {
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
	return TestResult{
		OK:        true,
		Provider:  id,
		Model:     modelName,
		LatencyMs: time.Since(start).Milliseconds(),
		Message:   "connected",
	}
}

func failTest(id ProviderID, modelName string, start time.Time, msg string) TestResult {
	return TestResult{
		OK:        false,
		Provider:  id,
		Model:     modelName,
		LatencyMs: time.Since(start).Milliseconds(),
		Message:   msg,
	}
}

func (m *Manager) streamCloudChat(ctx context.Context, id ProviderID, pc providerConfig, endpoint string, req ChatRequest, onDelta func(string) error) (ProviderID, string, error) {
	modelName := effectiveModel(id, pc)
	stored, err := m.secrets.Load(ctx)
	if err != nil {
		stored = map[string]string{}
	}
	backend := m.secrets.Backend()
	sysPrompt := SystemPrompt(req.Scan)

	switch id {
	case ProviderAnthropic:
		key, _ := resolveAPIKey(stored, backend, secretAnthropicAPIKey, "ANTHROPIC_API_KEY")
		if key == "" {
			return id, modelName, errors.New("Anthropic API key is not configured")
		}
		err := m.streamAnthropic(ctx, cloudBaseURL(id, endpoint, ""), key, modelName, sysPrompt, req.Messages, onDelta)
		return id, modelName, err

	case ProviderOpenAI:
		key, _ := resolveAPIKey(stored, backend, secretOpenAIAPIKey, "OPENAI_API_KEY")
		if key == "" {
			return id, modelName, errors.New("OpenAI API key is not configured")
		}
		err := m.streamOpenAI(ctx, cloudBaseURL(id, endpoint, ""), key, modelName, sysPrompt, req.Messages, onDelta)
		return id, modelName, err

	case ProviderGemini:
		key, _ := resolveAPIKey(stored, backend, secretGeminiAPIKey, "GEMINI_API_KEY", "GOOGLE_API_KEY")
		if key == "" {
			return id, modelName, errors.New("Gemini API key is not configured")
		}
		err := m.streamGemini(ctx, cloudBaseURL(id, endpoint, ""), key, modelName, sysPrompt, req.Messages, onDelta)
		return id, modelName, err

	case ProviderBedrock:
		auth, err := resolveBedrockAuth(pc, stored, backend)
		if err != nil {
			return id, modelName, err
		}
		err = m.streamBedrock(ctx, cloudBaseURL(id, endpoint, auth.region), auth, modelName, sysPrompt, req.Messages, onDelta)
		return id, modelName, err

	default:
		return id, modelName, fmt.Errorf("unsupported cloud provider %q", id)
	}
}

func (m *Manager) streamAnthropic(ctx context.Context, baseURL, apiKey, modelName, systemPrompt string, msgs []Message, onDelta func(string) error) error {
	payload := map[string]any{
		"model":      modelName,
		"max_tokens": 4096,
		"system":     systemPrompt,
		"messages":   msgs,
		"stream":     true,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("x-api-key", apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readHTTPError("anthropic", resp)
	}

	return scanSSE(resp.Body, func(data string) (bool, error) {
		if data == "[DONE]" {
			return true, nil
		}
		var evt struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &evt); err != nil {
			return false, nil
		}
		switch evt.Type {
		case "error":
			if evt.Error != nil && evt.Error.Message != "" {
				return true, errors.New(evt.Error.Message)
			}
			return true, errors.New("anthropic stream error")
		case "message_stop":
			return true, nil
		case "content_block_delta":
			if evt.Delta.Type == "text_delta" && evt.Delta.Text != "" {
				if err := onDelta(evt.Delta.Text); err != nil {
					return true, err
				}
			}
		}
		return false, nil
	})
}

func (m *Manager) streamOpenAI(ctx context.Context, baseURL, apiKey, modelName, systemPrompt string, msgs []Message, onDelta func(string) error) error {
	allMsgs := make([]Message, 0, len(msgs)+1)
	if systemPrompt != "" {
		allMsgs = append(allMsgs, Message{Role: "system", Content: systemPrompt})
	}
	allMsgs = append(allMsgs, msgs...)

	body, err := json.Marshal(map[string]any{
		"model":    modelName,
		"messages": allMsgs,
		"stream":   true,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, localHTTPV1Base(baseURL)+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readHTTPError("openai", resp)
	}

	return scanSSE(resp.Body, func(data string) (bool, error) {
		if data == "[DONE]" {
			return true, nil
		}
		var evt struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &evt); err != nil {
			return false, nil
		}
		if len(evt.Choices) > 0 && evt.Choices[0].Delta.Content != "" {
			if err := onDelta(evt.Choices[0].Delta.Content); err != nil {
				return true, err
			}
		}
		return false, nil
	})
}

func (m *Manager) streamGemini(ctx context.Context, baseURL, apiKey, modelName, systemPrompt string, msgs []Message, onDelta func(string) error) error {
	contents := make([]map[string]any, 0, len(msgs))
	for _, msg := range msgs {
		role := "user"
		if msg.Role == "assistant" || msg.Role == "model" {
			role = "model"
		}
		contents = append(contents, map[string]any{
			"role":  role,
			"parts": []map[string]string{{"text": msg.Content}},
		})
	}
	payload := map[string]any{
		"contents": contents,
	}
	if systemPrompt != "" {
		payload["systemInstruction"] = map[string]any{
			"parts": []map[string]string{{"text": systemPrompt}},
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	u := fmt.Sprintf("%s/v1beta/models/%s:streamGenerateContent?alt=sse", baseURL, url.PathEscape(modelName))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	// API key must travel in header, never in URL query string.
	req.Header.Set("x-goog-api-key", apiKey)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readHTTPError("gemini", resp)
	}

	return scanSSE(resp.Body, func(data string) (bool, error) {
		if data == "[DONE]" {
			return true, nil
		}
		var evt struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal([]byte(data), &evt); err != nil {
			return false, nil
		}
		if len(evt.Candidates) > 0 {
			for _, part := range evt.Candidates[0].Content.Parts {
				if part.Text != "" {
					if err := onDelta(part.Text); err != nil {
						return true, err
					}
				}
			}
		}
		return false, nil
	})
}

type bedrockAuth struct {
	mode         string
	region       string
	bearerToken  string
	accessKey    string
	secretKey    string
	sessionToken string
}

func resolveBedrockAuth(pc providerConfig, stored map[string]string, backend string) (bedrockAuth, error) {
	region := strings.TrimSpace(pc.Region)
	if region == "" {
		region = firstNonEmptyEnv("AWS_REGION", "AWS_DEFAULT_REGION")
	}

	bearer, _ := resolveAPIKey(stored, backend, secretBedrockAPIKey, "AWS_BEARER_TOKEN_BEDROCK")
	ak, _ := resolveAPIKey(stored, backend, secretBedrockAccessKey, "AWS_ACCESS_KEY_ID")
	sk, _ := resolveAPIKey(stored, backend, secretBedrockSecretKey, "AWS_SECRET_ACCESS_KEY")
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

	auth := bedrockAuth{mode: mode, region: region}
	switch mode {
	case "api_key":
		if bearer == "" {
			return auth, errors.New("Bedrock bearer token is not configured")
		}
		auth.bearerToken = bearer
	case "keys":
		if ak == "" || sk == "" {
			return auth, errors.New("AWS access key ID and secret access key are required")
		}
		auth.accessKey = ak
		auth.secretKey = sk
		auth.sessionToken = st
	case "profile":
		pAK, pSK, pST, pRegion, err := readAWSProfile(pc.AWSProfile)
		if err != nil {
			return auth, err
		}
		auth.accessKey = pAK
		auth.secretKey = pSK
		auth.sessionToken = pST
		if auth.region == "" && pRegion != "" {
			auth.region = pRegion
		}
	default:
		return auth, fmt.Errorf("unsupported AWS auth mode %q", mode)
	}

	if auth.region == "" {
		auth.region = "us-east-1"
	}
	return auth, nil
}

func applyBedrockAuth(req *http.Request, body []byte, auth bedrockAuth) error {
	if auth.mode == "api_key" {
		req.Header.Set("Authorization", "Bearer "+auth.bearerToken)
		return nil
	}
	return signAWSV4(req, body, auth.accessKey, auth.secretKey, auth.sessionToken, auth.region, "bedrock", time.Now())
}

func (m *Manager) streamBedrock(ctx context.Context, baseURL string, auth bedrockAuth, modelName, systemPrompt string, msgs []Message, onDelta func(string) error) error {
	bedrockMsgs := make([]map[string]any, 0, len(msgs))
	for _, msg := range msgs {
		role := "user"
		if msg.Role == "assistant" {
			role = "assistant"
		}
		bedrockMsgs = append(bedrockMsgs, map[string]any{
			"role":    role,
			"content": []map[string]string{{"text": msg.Content}},
		})
	}
	payload := map[string]any{
		"messages": bedrockMsgs,
	}
	if systemPrompt != "" {
		payload["system"] = []map[string]string{{"text": systemPrompt}}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	escapedModel := url.PathEscape(modelName)
	streamURL := fmt.Sprintf("%s/model/%s/converse-stream", baseURL, escapedModel)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, streamURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := applyBedrockAuth(req, body, auth); err != nil {
		return err
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "application/json") {
			return decodeBedrockConverseJSON(resp.Body, onDelta)
		}
		return decodeBedrockEventStream(resp.Body, onDelta)
	}

	// Fall back to non-streaming /converse if converse-stream is unsupported (404/400/501).
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNotImplemented {
		converseURL := fmt.Sprintf("%s/model/%s/converse", baseURL, escapedModel)
		fbReq, err := http.NewRequestWithContext(ctx, http.MethodPost, converseURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		fbReq.Header.Set("Content-Type", "application/json")
		if err := applyBedrockAuth(fbReq, body, auth); err != nil {
			return err
		}
		fbResp, err := m.httpClient.Do(fbReq)
		if err != nil {
			return err
		}
		defer fbResp.Body.Close()
		if fbResp.StatusCode < 200 || fbResp.StatusCode >= 300 {
			return readHTTPError("bedrock", fbResp)
		}
		return decodeBedrockConverseJSON(fbResp.Body, onDelta)
	}

	return readHTTPError("bedrock", resp)
}

func decodeBedrockConverseJSON(r io.Reader, onDelta func(string) error) error {
	var res struct {
		Output struct {
			Message struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
	}
	if err := json.NewDecoder(r).Decode(&res); err != nil {
		return fmt.Errorf("decode bedrock converse json: %w", err)
	}
	for _, block := range res.Output.Message.Content {
		if block.Text != "" {
			if err := onDelta(block.Text); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanSSE(r io.Reader, handleData func(data string) (bool, error)) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var dataBuf strings.Builder

	flush := func() (bool, error) {
		if dataBuf.Len() == 0 {
			return false, nil
		}
		payload := strings.TrimSpace(dataBuf.String())
		dataBuf.Reset()
		if payload == "" {
			return false, nil
		}
		return handleData(payload)
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			stop, err := flush()
			if err != nil {
				return err
			}
			if stop {
				return nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(strings.TrimSpace(after))
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	_, err := flush()
	return err
}

func readHTTPError(provider string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("%s HTTP %d: %s", provider, resp.StatusCode, strings.TrimSpace(string(body)))
}
