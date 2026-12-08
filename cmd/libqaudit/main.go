package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"time"
	"unsafe"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
)

type libScanRequest struct {
	Targets     []string `json:"targets"`
	Ports       []uint16 `json:"ports,omitempty"`
	Policies    []string `json:"policies,omitempty"`
	Offline     bool     `json:"offline,omitempty"`
	Gentle      bool     `json:"gentle,omitempty"`
	TimeoutMs   int      `json:"timeout_ms,omitempty"`
	Concurrency int      `json:"concurrency,omitempty"`
	ProxyURL    string   `json:"proxy_url,omitempty"`
	ProxyProto  string   `json:"proxy_proto,omitempty"`
	QDBPath     string   `json:"qdb_path,omitempty"`
}

type libScanResponse struct {
	TargetCount int                `json:"target_count,omitempty"`
	Results     []model.ScanResult `json:"results,omitempty"`
	Error       string             `json:"error,omitempty"`
}

//export QAuditScanJSON
func QAuditScanJSON(reqJSON *C.char) *C.char {
	if reqJSON == nil {
		return marshalCResponse(libScanResponse{Error: "null request pointer"})
	}
	raw := C.GoString(reqJSON)
	var req libScanRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return marshalCResponse(libScanResponse{Error: "invalid JSON request: " + err.Error()})
	}
	if len(req.Targets) == 0 {
		return marshalCResponse(libScanResponse{Error: "targets required"})
	}
	if len(req.Ports) == 0 {
		req.Ports = []uint16{443}
	}
	if len(req.Policies) == 0 {
		req.Policies = policy.DefaultPolicies
	}
	timeout := 3 * time.Second
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}

	ctx, cancel := context.WithTimeout(context.Background(), max(timeout*4, 30*time.Second))
	defer cancel()

	targets, err := engine.ExpandTargets(ctx, req.Targets, req.Ports, nil)
	if err != nil {
		return marshalCResponse(libScanResponse{Error: err.Error()})
	}
	for i := range targets {
		if req.ProxyProto != "" {
			targets[i].ProxyProto = req.ProxyProto
		}
	}

	var correlator engine.VulnCorrelator
	if req.QDBPath != "" {
		m, err := vulnengine.OpenQDBFile(req.QDBPath)
		if err != nil {
			return marshalCResponse(libScanResponse{Error: "open qdb: " + err.Error()})
		}
		correlator = m
	}

	scanner, err := engine.NewScanner(engine.Config{
		Timeout:        timeout,
		Gentle:         req.Gentle,
		Concurrency:    req.Concurrency,
		Offline:        req.Offline,
		ProxyURL:       req.ProxyURL,
		Policies:       req.Policies,
		VulnCorrelator: correlator,
	})
	if err != nil {
		return marshalCResponse(libScanResponse{Error: err.Error()})
	}
	defer scanner.Close()

	results := make([]model.ScanResult, 0, len(targets))
	for res := range scanner.ScanAll(ctx, targets) {
		results = append(results, res)
	}

	return marshalCResponse(libScanResponse{
		TargetCount: len(results),
		Results:     results,
	})
}

//export QAuditFree
func QAuditFree(ptr *C.char) {
	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

func marshalCResponse(resp libScanResponse) *C.char {
	b, err := json.Marshal(resp)
	if err != nil {
		return C.CString(`{"error":"marshal failure"}`)
	}
	return C.CString(string(b))
}

func main() {}
