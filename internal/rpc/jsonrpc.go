package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// Handler exposes core scanning operations for JSON-RPC 2.0 and gRPC adapters.
type Handler struct {
	Version string
	Scanner *engine.Scanner
}

type jsonRPCReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type jsonRPCResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ScanParams represents JSON-RPC "scan" arguments.
type ScanParams struct {
	Targets    []string `json:"targets"`
	Ports      []uint16 `json:"ports,omitempty"`
	Policies   []string `json:"policies,omitempty"`
	Offline    bool     `json:"offline,omitempty"`
	Gentle     bool     `json:"gentle,omitempty"`
	ProxyProto string   `json:"proxy_proto,omitempty"`
}

// ListenAndServeUnix serves line-delimited JSON-RPC 2.0 on a Unix domain socket path.
func (h *Handler) ListenAndServeUnix(ctx context.Context, sockPath string) error {
	_ = os.Remove(sockPath)
	lc := transport.NewHardenedListenConfig()
	ln, err := lc.Listen(ctx, "unix", sockPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = h.ServeStream(ctx, conn, conn)
		}(c)
	}
}

// ServeStream serves newline-delimited JSON-RPC 2.0 over r/w (stdio or Unix socket).
func (h *Handler) ServeStream(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 4<<20)
	enc := json.NewEncoder(w)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req jsonRPCReq
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(jsonRPCResp{JSONRPC: "2.0", Error: &jsonRPCError{Code: -32700, Message: "parse error"}})
			continue
		}
		resp := h.dispatch(ctx, req)
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (h *Handler) dispatch(ctx context.Context, req jsonRPCReq) jsonRPCResp {
	switch req.Method {
	case "health":
		ver := h.Version
		if ver == "" {
			ver = "2026.12.0-dev"
		}
		return jsonRPCResp{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"status": "ok", "version": ver},
		}
	case "scan", "targets.scan":
		var p ScanParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return jsonRPCResp{JSONRPC: "2.0", ID: req.ID, Error: &jsonRPCError{Code: -32602, Message: "invalid params"}}
		}
		if len(p.Targets) == 0 {
			return jsonRPCResp{JSONRPC: "2.0", ID: req.ID, Error: &jsonRPCError{Code: -32602, Message: "targets required"}}
		}
		if len(p.Ports) == 0 {
			p.Ports = []uint16{443}
		}
		targets, err := engine.ExpandTargets(ctx, p.Targets, p.Ports, nil)
		if err != nil {
			return jsonRPCResp{JSONRPC: "2.0", ID: req.ID, Error: &jsonRPCError{Code: -32000, Message: err.Error()}}
		}
		for i := range targets {
			if p.ProxyProto != "" {
				targets[i].ProxyProto = p.ProxyProto
			}
		}
		results := make([]model.ScanResult, 0, len(targets))
		for res := range h.Scanner.ScanAll(ctx, targets) {
			results = append(results, res)
		}
		return jsonRPCResp{JSONRPC: "2.0", ID: req.ID, Result: results}
	default:
		return jsonRPCResp{JSONRPC: "2.0", ID: req.ID, Error: &jsonRPCError{Code: -32601, Message: "method not found"}}
	}
}
