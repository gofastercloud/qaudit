// qaudit_compliance.go is a standalone Metasploit External JSON-RPC 2.0 module.
// It performs strictly non-exploitative cryptographic and Five Eyes PQC compliance
// checks using qaudit's pkg/engine and pkg/policy. It never attempts authentication
// or exploitation.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type moduleOption struct {
	Type        string   `json:"type"`
	Description string   `json:"description"`
	Required    bool     `json:"required"`
	Default     any      `json:"default"`
	Values      []string `json:"values,omitempty"`
}

type moduleMetadata struct {
	Name         string                  `json:"name"`
	Description  string                  `json:"description"`
	License      string                  `json:"license"`
	Authors      []string                `json:"authors"`
	Type         string                  `json:"type"`
	Capabilities []string                `json:"capabilities"`
	References   []map[string]string     `json:"references"`
	Notes        map[string][]string     `json:"notes"`
	Options      map[string]moduleOption `json:"options"`
}

type runConfig struct {
	Targets   []string
	Port      uint16
	Policies  []string
	Transport string
	Timeout   time.Duration
	Gentle    bool
	Offline   bool
	Stream    bool
}

func main() {
	if err := serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "msf_qaudit_compliance: %v\n", err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "invalid JSON-RPC request"},
			})
			continue
		}
		if req.JSONRPC != "" && req.JSONRPC != "2.0" {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32600, Message: "unsupported jsonrpc version"},
			})
			continue
		}

		resp := dispatch(ctx, req, enc)
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func dispatch(ctx context.Context, req rpcRequest, enc *json.Encoder) rpcResponse {
	switch req.Method {
	case "describe":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  buildDescribeMetadata(),
		}
	case "run":
		cfg, err := parseRunConfig(req.Params)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: err.Error()},
			}
		}
		res, err := executeAudit(ctx, cfg, enc)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32000, Message: err.Error()},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}
	case "check":
		cfg, err := parseRunConfig(req.Params)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: err.Error()},
			}
		}
		res, err := executeCheck(ctx, cfg)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32000, Message: err.Error()},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func buildDescribeMetadata() moduleMetadata {
	return moduleMetadata{
		Name: "qaudit Post-Quantum Cryptography & Compliance Auditor",
		Description: "Strictly non-exploitative Five Eyes PQC (ML-KEM / ML-DSA / RFC 9370 ADDKE), " +
			"CA/B Forum 2026, Chrome 164, and protocol hygiene compliance module backed by qaudit pkg/engine and pkg/policy. " +
			"Performs read-only cryptographic handshakes and never attempts authentication or exploitation.",
		License: "Apache-2.0",
		Authors: []string{"qaudit Contributors"},
		Type:    "single_scanner",
		Capabilities: []string{
			"run",
			"check",
		},
		References: []map[string]string{
			{"type": "URL", "ref": "https://csrc.nist.gov/pubs/ir/8547/ipd"},
			{"type": "URL", "ref": "https://datatracker.ietf.org/doc/rfc10024/"},
			{"type": "URL", "ref": "https://datatracker.ietf.org/doc/rfc9370/"},
		},
		Notes: map[string][]string{
			"Stability":   {"CRASH_SAFE"},
			"SideEffects": {"IOC_IN_LOGS"},
			"Reliability": {"REPEATABLE_SESSION"},
		},
		Options: map[string]moduleOption{
			"rhosts": {
				Type:        "address_range",
				Description: "Target host(s), CIDR, or hostname to audit via read-only handshake",
				Required:    true,
				Default:     "",
			},
			"rport": {
				Type:        "port",
				Description: "Target network port to probe",
				Required:    true,
				Default:     443,
			},
			"policies": {
				Type:        "string",
				Description: "Comma-separated compliance policies to evaluate",
				Required:    false,
				Default:     strings.Join(policy.DefaultPolicies, ","),
			},
			"transport": {
				Type:        "enum",
				Description: "Transport protocol hint (auto, tls, quic, dtls, ssh, ikev2)",
				Required:    false,
				Default:     "auto",
				Values:      []string{"auto", "tls", "quic", "dtls", "ssh", "ikev2"},
			},
			"timeout": {
				Type:        "int",
				Description: "Per-probe timeout in seconds",
				Required:    false,
				Default:     3,
			},
			"gentle": {
				Type:        "bool",
				Description: "Cap per-IP concurrency to GentleMaxConnsPerIP (2)",
				Required:    false,
				Default:     false,
			},
			"offline": {
				Type:        "bool",
				Description: "Disable live DNS/GeoIP fallback enrichment",
				Required:    false,
				Default:     true,
			},
		},
	}
}

func parseRunConfig(raw json.RawMessage) (runConfig, error) {
	cfg := runConfig{
		Port:      443,
		Policies:  append([]string(nil), policy.DefaultPolicies...),
		Transport: "auto",
		Timeout:   3 * time.Second,
		Offline:   true,
	}
	if len(raw) == 0 || string(raw) == "null" {
		return cfg, fmt.Errorf("params required")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return cfg, fmt.Errorf("invalid params JSON: %w", err)
	}

	// Normalize keys case-insensitively (Metasploit passes lowercase or uppercase option names).
	norm := make(map[string]any, len(m))
	for k, v := range m {
		norm[strings.ToLower(strings.TrimSpace(k))] = v
	}

	targetRaw := firstString(norm, "rhosts", "rhost", "target", "targets")
	if targetsSlice, ok := norm["targets"].([]any); ok && len(targetsSlice) > 0 {
		for _, item := range targetsSlice {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				cfg.Targets = append(cfg.Targets, strings.TrimSpace(s))
			}
		}
	} else if targetRaw != "" {
		for _, part := range strings.FieldsFunc(targetRaw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if p := strings.TrimSpace(part); p != "" {
				cfg.Targets = append(cfg.Targets, p)
			}
		}
	}
	if len(cfg.Targets) == 0 {
		return cfg, fmt.Errorf("missing required option rhosts/rhost")
	}

	if pVal, ok := firstAny(norm, "rport", "port"); ok {
		pNum, err := toInt(pVal)
		if err != nil || pNum < 1 || pNum > 65535 {
			return cfg, fmt.Errorf("invalid rport value")
		}
		cfg.Port = uint16(pNum)
	}

	if polRaw := firstString(norm, "policies", "policy"); polRaw != "" {
		var pols []string
		for _, p := range strings.Split(polRaw, ",") {
			if t := strings.TrimSpace(p); t != "" {
				pols = append(pols, t)
			}
		}
		if len(pols) > 0 {
			cfg.Policies = pols
		}
	}

	if tr := strings.ToLower(firstString(norm, "transport")); tr != "" {
		cfg.Transport = tr
	}

	if tVal, ok := firstAny(norm, "timeout"); ok {
		sec, err := toInt(tVal)
		if err == nil && sec > 0 && sec <= 120 {
			cfg.Timeout = time.Duration(sec) * time.Second
		}
	}

	if gVal, ok := firstAny(norm, "gentle"); ok {
		cfg.Gentle = toBool(gVal)
	}
	if oVal, ok := firstAny(norm, "offline"); ok {
		cfg.Offline = toBool(oVal)
	}
	if sVal, ok := firstAny(norm, "stream"); ok {
		cfg.Stream = toBool(sVal)
	}

	return cfg, nil
}

func runScanner(ctx context.Context, cfg runConfig) ([]model.ScanResult, error) {
	sc, err := engine.NewScanner(engine.Config{
		Timeout:  cfg.Timeout,
		Gentle:   cfg.Gentle,
		Offline:  cfg.Offline,
		Policies: cfg.Policies,
	})
	if err != nil {
		return nil, err
	}
	defer sc.Close()

	targets, err := engine.ExpandTargets(ctx, cfg.Targets, []uint16{cfg.Port}, nil)
	if err != nil {
		return nil, err
	}
	if cfg.Transport != "" && cfg.Transport != "auto" {
		tk := model.TransportKind(cfg.Transport)
		for i := range targets {
			targets[i].Transport = tk
		}
	}

	eval := policy.NewEvaluator(policy.NewCertMemoCache())
	now := time.Now().UTC()

	var results []model.ScanResult
	for res := range sc.ScanAll(ctx, targets) {
		if len(res.Findings) == 0 {
			res.Findings = eval.Evaluate(now, res.Target, &res.Transcript, cfg.Policies)
		}
		results = append(results, res)
	}
	return results, nil
}

func executeAudit(ctx context.Context, cfg runConfig, enc *json.Encoder) (map[string]any, error) {
	results, err := runScanner(ctx, cfg)
	if err != nil {
		return nil, err
	}

	totalFindings := 0
	maxSev := model.SeverityInfo
	policyCounts := make(map[string]int)

	for _, res := range results {
		totalFindings += len(res.Findings)
		for _, f := range res.Findings {
			policyCounts[f.Policy]++
			if model.SeverityRank(f.Severity) > model.SeverityRank(maxSev) {
				maxSev = f.Severity
			}
			if cfg.Stream && enc != nil {
				_ = enc.Encode(rpcNotification{
					JSONRPC: "2.0",
					Method:  "message",
					Params: map[string]any{
						"level":   "warning",
						"message": fmt.Sprintf("[%s] %s (%s): %s", f.Severity, f.RuleID, f.Policy, f.Title),
					},
				})
			}
		}
		if cfg.Stream && enc != nil {
			_ = enc.Encode(rpcNotification{
				JSONRPC: "2.0",
				Method:  "report",
				Params: map[string]any{
					"type": "note",
					"data": map[string]any{
						"host":     res.Target.IP,
						"port":     res.Target.Port,
						"proto":    string(res.Target.Transport),
						"type":     "qaudit.compliance",
						"findings": res.Findings,
					},
				},
			})
		}
	}

	return map[string]any{
		"non_exploitative": true,
		"targets_scanned":  len(results),
		"total_findings":   totalFindings,
		"max_severity":     string(maxSev),
		"compliant":        totalFindings == 0,
		"policy_breakdown": policyCounts,
		"results":          results,
		"message": fmt.Sprintf(
			"qaudit compliance audit complete: targets=%d findings=%d max_severity=%s",
			len(results), totalFindings, maxSev,
		),
	}, nil
}

func executeCheck(ctx context.Context, cfg runConfig) (map[string]any, error) {
	results, err := runScanner(ctx, cfg)
	if err != nil {
		return nil, err
	}

	var allFindings []model.Finding
	maxSev := model.SeverityInfo
	successCount := 0
	var probeErrors []string

	for _, res := range results {
		allFindings = append(allFindings, res.Findings...)
		for _, f := range res.Findings {
			if model.SeverityRank(f.Severity) > model.SeverityRank(maxSev) {
				maxSev = f.Severity
			}
		}
		targetSucceeded := false
		if res.Transcript.TLS != nil {
			if res.Transcript.TLS.NegotiatedVersion != "" {
				targetSucceeded = true
			} else if len(res.Transcript.TLS.Errors) > 0 {
				probeErrors = append(probeErrors, res.Transcript.TLS.Errors...)
			}
		}
		if res.Transcript.SSH != nil {
			if res.Transcript.SSH.Banner != "" {
				targetSucceeded = true
			} else if len(res.Transcript.SSH.Errors) > 0 {
				probeErrors = append(probeErrors, res.Transcript.SSH.Errors...)
			}
		}
		if res.Transcript.QUIC != nil {
			if res.Transcript.QUIC.Version != "" {
				targetSucceeded = true
			} else if len(res.Transcript.QUIC.Errors) > 0 {
				probeErrors = append(probeErrors, res.Transcript.QUIC.Errors...)
			}
		}
		if res.Transcript.IKEv2 != nil {
			if res.Transcript.IKEv2.ResponderSPI != "" {
				targetSucceeded = true
			} else if len(res.Transcript.IKEv2.Errors) > 0 {
				probeErrors = append(probeErrors, res.Transcript.IKEv2.Errors...)
			}
		}
		if res.Transcript.DTLS != nil {
			if res.Transcript.DTLS.NegotiatedVersion != "" {
				targetSucceeded = true
			} else if len(res.Transcript.DTLS.Errors) > 0 {
				probeErrors = append(probeErrors, res.Transcript.DTLS.Errors...)
			}
		}
		if targetSucceeded {
			successCount++
		}
	}

	code := "safe"
	reason := "Endpoint satisfies evaluated PQC and cryptographic hygiene policies."
	if successCount == 0 && (len(probeErrors) > 0 || len(results) == 0) {
		code = "unknown"
		reason = "Target did not complete cryptographic handshake probe."
		if len(probeErrors) > 0 {
			reason = "Target handshake failed: " + probeErrors[0]
		}
	} else if len(allFindings) > 0 {
		if model.SeverityRank(maxSev) >= model.SeverityRank(model.SeverityHigh) {
			code = "vulnerable"
		} else {
			code = "appears"
		}
		reason = fmt.Sprintf("Detected %d cryptographic/PQC compliance finding(s) (max severity: %s).", len(allFindings), maxSev)
	}

	return map[string]any{
		"non_exploitative": true,
		"code":             code,
		"reason":           reason,
		"findings_count":   len(allFindings),
		"max_severity":     string(maxSev),
		"findings":         allFindings,
	}, nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func firstAny(m map[string]any, keys ...string) (any, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v, true
		}
	}
	return nil, false
}

func toInt(v any) (int, error) {
	switch x := v.(type) {
	case float64:
		return int(x), nil
	case int:
		return x, nil
	case string:
		return strconv.Atoi(strings.TrimSpace(x))
	default:
		return 0, fmt.Errorf("not an integer")
	}
}

func toBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		return s == "true" || s == "1" || s == "yes"
	case float64:
		return x != 0
	default:
		return false
	}
}
