package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func detectLocalBinary(id ProviderID, customPath string) (string, bool, string) {
	if p := strings.TrimSpace(customPath); p != "" {
		resolved, err := resolveExecutable(p)
		if err != nil {
			return "", false, err.Error()
		}
		return resolved, true, "configured binary ready"
	}

	var candidates []string
	switch id {
	case ProviderAntigravity:
		candidates = []string{"antigravity", "agy"}
	case ProviderClaudeCode:
		candidates = []string{"claude"}
	case ProviderCodex:
		candidates = []string{"codex"}
	}

	for _, name := range candidates {
		if resolved, err := resolveExecutable(name); err == nil {
			return resolved, true, "detected on PATH"
		}
	}
	return "", false, fmt.Sprintf("binary not found on PATH (%s)", strings.Join(candidates, ", "))
}

func resolveExecutable(nameOrPath string) (string, error) {
	path, err := exec.LookPath(nameOrPath)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("%s is a directory", path)
	}
	if info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s is not executable", path)
	}
	return path, nil
}

func antigravityACPArgs(binPath string) []string {
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(binPath), filepath.Ext(binPath)))
	if base == "agy" {
		return []string{"acp"}
	}
	return []string{"--acp"}
}

func (m *Manager) testLocalConnection(ctx context.Context, id ProviderID, pc providerConfig, start time.Time) TestResult {
	binPath, ok, note := detectLocalBinary(id, pc.BinaryPath)
	if !ok {
		return failTest(id, "", start, note)
	}

	testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if id == ProviderAntigravity {
		info, err := testAntigravityACP(testCtx, binPath)
		if err != nil {
			return failTest(id, "", start, err.Error())
		}
		return TestResult{
			OK:        true,
			Provider:  id,
			Model:     "acp",
			LatencyMs: time.Since(start).Milliseconds(),
			Message:   info,
		}
	}

	cmd := exec.CommandContext(testCtx, binPath, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return failTest(id, "", start, msg)
	}
	ver := strings.TrimSpace(string(out))
	if ver == "" {
		ver = "ready"
	}
	return TestResult{
		OK:        true,
		Provider:  id,
		Model:     "cli",
		LatencyMs: time.Since(start).Milliseconds(),
		Message:   ver,
	}
}

func testAntigravityACP(ctx context.Context, binPath string) (string, error) {
	args := antigravityACPArgs(binPath)
	cmd := exec.CommandContext(ctx, binPath, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return "", err
	}

	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion":    1,
			"clientCapabilities": map[string]any{},
			"clientInfo":         map[string]string{"name": "qaudit", "version": "1.0.0"},
		},
	}
	if err := writeJSONLine(stdin, initReq); err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		return "", err
	}
	_ = stdin.Close()

	reader := bufio.NewReader(stdout)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			var msg acpMessage
			if jsonErr := json.Unmarshal(bytes.TrimSpace(line), &msg); jsonErr == nil && msg.ID != nil && *msg.ID == 1 {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				_ = cmd.Wait()
				if msg.Error != nil {
					return "", fmt.Errorf("ACP initialize error: %s", msg.Error.Message)
				}
				return "ACP handshake OK", nil
			}
		}
		if err != nil {
			_ = cmd.Wait()
			if stderr.Len() > 0 {
				return "", fmt.Errorf("ACP initialize failed: %s", strings.TrimSpace(stderr.String()))
			}
			return "", fmt.Errorf("ACP initialize failed: %w", err)
		}
	}
}

func (m *Manager) streamLocalChat(ctx context.Context, id ProviderID, pc providerConfig, req ChatRequest, onDelta func(string) error) (ProviderID, string, error) {
	binPath, ok, note := detectLocalBinary(id, pc.BinaryPath)
	if !ok {
		return id, "", errors.New(note)
	}

	prompt := buildLocalPrompt(req)

	switch id {
	case ProviderAntigravity:
		return id, "acp", streamAntigravityACP(ctx, binPath, prompt, onDelta)
	case ProviderClaudeCode:
		return id, "cli", streamClaudeCode(ctx, binPath, prompt, onDelta)
	case ProviderCodex:
		return id, "cli", streamCodexCLI(ctx, binPath, prompt, onDelta)
	default:
		return id, "", fmt.Errorf("unsupported local provider %q", id)
	}
}

func buildLocalPrompt(req ChatRequest) string {
	var b strings.Builder
	sys := SystemPrompt(req.Scan)
	if sys != "" {
		b.WriteString(sys)
		b.WriteString("\n\n")
	}
	if len(req.Messages) == 1 && req.Messages[0].Role == "user" {
		b.WriteString(req.Messages[0].Content)
		return b.String()
	}
	b.WriteString("Conversation:\n")
	for _, m := range req.Messages {
		role := strings.ToUpper(strings.TrimSpace(m.Role))
		if role == "" {
			role = "USER"
		}
		b.WriteString(role)
		b.WriteString(": ")
		b.WriteString(m.Content)
		b.WriteString("\n\n")
	}
	return strings.TrimSpace(b.String())
}

type acpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type acpMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *acpError       `json:"error,omitempty"`
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func streamAntigravityACP(ctx context.Context, binPath, prompt string, onDelta func(string) error) error {
	args := antigravityACPArgs(binPath)
	cmd := exec.CommandContext(ctx, binPath, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return err
	}

	reader := bufio.NewReader(stdout)
	sendAndWait := func(id int, method string, params any) (acpMessage, error) {
		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		}
		if err := writeJSONLine(stdin, req); err != nil {
			return acpMessage{}, err
		}
		for {
			line, readErr := reader.ReadBytes('\n')
			if len(line) > 0 {
				var msg acpMessage
				if json.Unmarshal(bytes.TrimSpace(line), &msg) == nil {
					if msg.Method == "session/update" {
						if text := extractACPUpdateText(msg.Params); text != "" {
							if cbErr := onDelta(text); cbErr != nil {
								return acpMessage{}, cbErr
							}
						}
						continue
					}
					if msg.ID != nil && *msg.ID == id {
						if msg.Error != nil {
							return msg, fmt.Errorf("ACP %s error: %s", method, msg.Error.Message)
						}
						return msg, nil
					}
				}
			}
			if readErr != nil {
				return acpMessage{}, readErr
			}
		}
	}

	_, err = sendAndWait(1, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{},
		"clientInfo":         map[string]string{"name": "qaudit", "version": "1.0.0"},
	})
	if err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		return err
	}

	cwd, _ := os.Getwd()
	if cwd == "" {
		cwd = "."
	}
	sessMsg, err := sendAndWait(2, "session/new", map[string]any{
		"cwd":        cwd,
		"mcpServers": []any{},
	})
	if err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		return err
	}
	var sessResult struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(sessMsg.Result, &sessResult); err != nil || sessResult.SessionID == "" {
		_ = stdin.Close()
		_ = cmd.Wait()
		return errors.New("ACP session/new returned empty sessionId")
	}

	_, err = sendAndWait(3, "session/prompt", map[string]any{
		"sessionId": sessResult.SessionID,
		"prompt": []map[string]string{
			{"type": "text", "text": prompt},
		},
	})
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if err != nil {
		return err
	}
	if waitErr != nil && stderr.Len() > 0 {
		return fmt.Errorf("%w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return waitErr
}

func extractACPUpdateText(params json.RawMessage) string {
	if len(params) == 0 {
		return ""
	}
	var p struct {
		Update struct {
			SessionUpdate string `json:"sessionUpdate"`
			Content       struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"update"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return ""
	}
	if p.Update.SessionUpdate == "agent_message_chunk" && p.Update.Content.Text != "" {
		return p.Update.Content.Text
	}
	return ""
}

func streamClaudeCode(ctx context.Context, binPath, prompt string, onDelta func(string) error) error {
	// Prompt is piped on stdin; never placed in argv.
	cmd := exec.CommandContext(ctx, binPath, "-p", "--output-format", "stream-json", "--verbose")
	cmd.Stdin = strings.NewReader(prompt)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return err
	}

	emitted := false
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var evt struct {
			Type    string `json:"type"`
			Result  string `json:"result"`
			Message struct {
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
			} `json:"message"`
			Delta struct {
				Text string `json:"text"`
			} `json:"delta"`
			Event struct {
				Delta struct {
					Text string `json:"text"`
				} `json:"delta"`
			} `json:"event"`
		}
		if err := json.Unmarshal([]byte(line), &evt); err == nil && evt.Type != "" {
			switch evt.Type {
			case "assistant":
				for _, c := range evt.Message.Content {
					if c.Type == "text" && c.Text != "" {
						emitted = true
						if err := onDelta(c.Text); err != nil {
							_ = cmd.Wait()
							return err
						}
					}
				}
			case "content_block_delta":
				if evt.Delta.Text != "" {
					emitted = true
					if err := onDelta(evt.Delta.Text); err != nil {
						_ = cmd.Wait()
						return err
					}
				}
			case "stream_event":
				if evt.Event.Delta.Text != "" {
					emitted = true
					if err := onDelta(evt.Event.Delta.Text); err != nil {
						_ = cmd.Wait()
						return err
					}
				}
			case "result":
				if !emitted && evt.Result != "" {
					emitted = true
					if err := onDelta(evt.Result); err != nil {
						_ = cmd.Wait()
						return err
					}
				}
			}
			continue
		}

		// Plain-text fallback if stdout is non-JSON.
		emitted = true
		if err := onDelta(line + "\n"); err != nil {
			_ = cmd.Wait()
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		_ = cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		if stderr.Len() > 0 {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return err
	}
	return nil
}

func streamCodexCLI(ctx context.Context, binPath, prompt string, onDelta func(string) error) error {
	// Prompt is piped on stdin via `-`.
	cmd := exec.CommandContext(ctx, binPath, "exec", "--skip-git-repo-check", "-")
	cmd.Stdin = strings.NewReader(prompt)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return err
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "{") {
			var evt struct {
				Type    string `json:"type"`
				Delta   string `json:"delta"`
				Content string `json:"content"`
				Text    string `json:"text"`
				Item    *struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"item"`
				Msg *struct {
					Text string `json:"text"`
				} `json:"msg"`
			}
			if err := json.Unmarshal([]byte(trimmed), &evt); err == nil {
				var txt string
				switch {
				case evt.Delta != "":
					txt = evt.Delta
				case evt.Item != nil && evt.Item.Text != "":
					txt = evt.Item.Text
				case evt.Msg != nil && evt.Msg.Text != "":
					txt = evt.Msg.Text
				case evt.Text != "":
					txt = evt.Text
				case evt.Content != "":
					txt = evt.Content
				}
				if txt != "" {
					if err := onDelta(txt); err != nil {
						_ = cmd.Wait()
						return err
					}
				}
				continue
			}
		}
		if err := onDelta(line + "\n"); err != nil {
			_ = cmd.Wait()
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		_ = cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		if stderr.Len() > 0 {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return err
	}
	return nil
}
