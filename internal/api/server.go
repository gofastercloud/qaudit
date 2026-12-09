package api

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/internal/ai"
	"github.com/gofastercloud/qaudit/internal/ui"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// Server exposes HTTP/2 REST + SSE endpoints, optional bbolt persistence,
// and an optional mounted MCP Streamable HTTP handler.
type Server struct {
	Version    string
	Scanner    *engine.Scanner
	Store      *Store
	Correlator engine.VulnCorrelator
	AIManager  *ai.Manager
	MCPHandler http.Handler
	UIHandler  http.Handler

	mu     sync.RWMutex
	mem    map[string]model.ScanResult
	events map[string][]string
	queue  *scanQueue
}

// NewServer constructs an HTTP/2 REST + SSE API server with the embedded self-hosted UI.
func NewServer(version string, scanner *engine.Scanner, store *Store) *Server {
	if version == "" {
		version = "2026.12.0-dev"
	}
	return &Server{
		Version:   version,
		Scanner:   scanner,
		Store:     store,
		AIManager: ai.NewDefaultManager(),
		UIHandler: ui.Handler(),
		mem:       make(map[string]model.ScanResult),
		events:    make(map[string][]string),
		queue:     newScanQueue(),
	}
}

// Close stops background queue workers associated with the server.
func (s *Server) Close() {
	if s != nil && s.queue != nil {
		s.queue.stop()
	}
}

// Handler returns the root http.Handler serving REST, SSE, embedded UI, and optional MCP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /api/v1/scans", s.handleCreateScan)
	mux.HandleFunc("GET /api/v1/scans", s.handleListScans)
	mux.HandleFunc("GET /api/v1/scans/{id}", s.handleGetScan)
	mux.HandleFunc("GET /api/v1/scans/{id}/cbom", s.handleGetCBOM)
	mux.HandleFunc("GET /api/v1/scans/{id}/sarif", s.handleGetSARIF)
	mux.HandleFunc("GET /api/v1/scans/{id}/markdown", s.handleGetMarkdown)
	mux.HandleFunc("GET /api/v1/scans/{id}/events", s.handleScanEvents)
	mux.HandleFunc("POST /api/v1/queue", s.handleEnqueueScan)
	mux.HandleFunc("GET /api/v1/queue", s.handleListQueue)
	mux.HandleFunc("GET /api/v1/queue/events", s.handleQueueEvents)
	mux.HandleFunc("GET /api/v1/queue/{id}", s.handleGetQueueJob)
	mux.HandleFunc("DELETE /api/v1/queue/{id}", s.handleCancelQueueJob)
	mux.HandleFunc("POST /api/v1/cbom/diff", s.handleDiffCBOM)
	mux.HandleFunc("POST /api/v1/vulns/reevaluate", s.handleReevaluateKEV)
	mux.HandleFunc("GET /api/v1/keys/reuse", s.handleGetKeyReuse)
	mux.HandleFunc("GET /api/v1/ai/settings", s.handleGetAISettings)
	mux.HandleFunc("PUT /api/v1/ai/settings", s.handleUpdateAISettings)
	mux.HandleFunc("POST /api/v1/ai/test", s.handleTestAI)
	mux.HandleFunc("POST /api/v1/ai/chat", s.handleAIChat)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "API endpoint not found")
	})
	if s.MCPHandler != nil {
		mux.Handle("/mcp", s.MCPHandler)
		mux.Handle("/.well-known/oauth-protected-resource", s.MCPHandler)
	}
	if s.UIHandler != nil {
		mux.Handle("/", s.UIHandler)
	}
	return mux
}

// ListenAndServe serves HTTP/2 + HTTP/1.1 via a hardened non-MPTCP listener until ctx cancels.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	defer s.Close()
	lc := transport.NewHardenedListenConfig()
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		s.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"version":       s.Version,
		"fips_enforced": fips140.Enforced(),
	})
}

type createScanReq struct {
	Targets    []string `json:"targets"`
	Ports      []uint16 `json:"ports,omitempty"`
	ProxyProto string   `json:"proxy_proto,omitempty"`
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	var req createScanReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if len(req.Targets) == 0 {
		writeError(w, http.StatusBadRequest, "targets required")
		return
	}
	if len(req.Ports) == 0 {
		req.Ports = []uint16{443}
	}
	targets, err := engine.ExpandTargets(r.Context(), req.Targets, req.Ports, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for i := range targets {
		if req.ProxyProto != "" {
			targets[i].ProxyProto = req.ProxyProto
		}
	}

	var results []model.ScanResult
	for res := range s.Scanner.ScanAll(r.Context(), targets) {
		s.saveResult(res)
		results = append(results, res)
	}
	if len(results) == 0 {
		writeError(w, http.StatusInternalServerError, "no scan results generated")
		return
	}
	batchID := results[0].ScanID
	s.appendEvent(batchID, fmt.Sprintf("completed targets=%d", len(results)))

	writeJSON(w, http.StatusCreated, map[string]any{
		"scan_id":       batchID,
		"target_count":  len(results),
		"results":       results,
	})
}

func (s *Server) handleListScans(w http.ResponseWriter, _ *http.Request) {
	if s.Store != nil {
		list, err := s.Store.ListScans()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.ScanResult{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"scans": list})
		return
	}
	s.mu.RLock()
	list := make([]model.ScanResult, 0, len(s.mem))
	for _, r := range s.mem {
		list = append(list, r)
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"scans": list})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, ok := s.loadResult(id)
	if !ok {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reportFilename(res, "json")))
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetCBOM(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, ok := s.loadResult(id)
	if !ok {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	var buf bytes.Buffer
	if err := governance.WriteCycloneDX17(&buf, governance.CBOMOptions{SpecVersion: "1.7", ToolVersion: s.Version}, res); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reportFilename(res, "cdx.json")))
	}
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleGetMarkdown(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, ok := s.loadResult(id)
	if !ok {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	var buf bytes.Buffer
	if err := WriteMarkdownReport(&buf, s.Version, res); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reportFilename(res, "md")))
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func reportFilename(res model.ScanResult, ext string) string {
	host := res.Target.FQDN
	if host == "" {
		host = res.Target.IP
	}
	if host == "" {
		host = "target"
	}
	var clean strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			clean.WriteRune(r)
		} else {
			clean.WriteByte('_')
		}
	}
	id := res.ScanID
	if id == "" {
		id = "report"
	}
	return fmt.Sprintf("qaudit-%s-%s.%s", clean.String(), id, ext)
}

func (s *Server) handleGetSARIF(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, ok := s.loadResult(id)
	if !ok {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	var buf bytes.Buffer
	if err := model.WriteSARIF(&buf, s.Version, res); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reportFilename(res, "sarif.json")))
	}
	w.Header().Set("Content-Type", "application/sarif+json")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleScanEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, ok := s.loadResult(id)
	if !ok {
		writeError(w, http.StatusNotFound, "scan not found")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, _ := w.(http.Flusher)

	evBytes, _ := json.Marshal(map[string]any{
		"scan_id":        res.ScanID,
		"total_findings": res.Summary.TotalFindings,
		"max_severity":   res.Summary.MaxSeverity,
	})
	_, _ = fmt.Fprintf(w, "event: scan_completed\ndata: %s\n\n", evBytes)
	if flusher != nil {
		flusher.Flush()
	}
}

func (s *Server) handleDiffCBOM(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BaselineJSON   json.RawMessage `json:"baseline_json"`
		CurrentJSON    json.RawMessage `json:"current_json"`
		ShelfLifeYears float64         `json:"shelf_life_years"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	rep, err := governance.DiffCBOMs(body.BaselineJSON, body.CurrentJSON, body.ShelfLifeYears)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleReevaluateKEV(w http.ResponseWriter, _ *http.Request) {
	if s.Store == nil || s.Correlator == nil {
		writeError(w, http.StatusServiceUnavailable, "store or correlator not configured")
		return
	}
	updated, newlyKEV, err := s.Store.ReevaluateKEV(s.Correlator)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"updated_scans":    updated,
		"newly_kev_active": newlyKEV,
	})
}

func (s *Server) handleGetKeyReuse(w http.ResponseWriter, r *http.Request) {
	minEndpoints := 2
	if raw := strings.TrimSpace(r.URL.Query().Get("min_endpoints")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid min_endpoints")
			return
		}
		if n > 1 {
			minEndpoints = n
		}
	}
	if s.Store != nil {
		rep, err := s.Store.FindKeyReuse(minEndpoints)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, rep)
		return
	}
	index := make(map[string]map[string]KeyEndpointRef)
	s.mu.RLock()
	for _, res := range s.mem {
		collectScanSPKI(index, res)
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, buildKeyReuseReport(index, minEndpoints, time.Now().UTC()))
}

func (s *Server) saveResult(res model.ScanResult) {
	s.mu.Lock()
	s.mem[res.ScanID] = res
	s.mu.Unlock()
	if s.Store != nil {
		_ = s.Store.SaveScan(res)
	}
}

func (s *Server) loadResult(id string) (model.ScanResult, bool) {
	if s.Store != nil {
		if r, ok, err := s.Store.GetScan(id); err == nil && ok {
			return r, true
		}
	}
	s.mu.RLock()
	r, ok := s.mem[id]
	s.mu.RUnlock()
	return r, ok
}

func (s *Server) appendEvent(scanID, ev string) {
	s.mu.Lock()
	s.events[scanID] = append(s.events[scanID], ev)
	s.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": strings.TrimSpace(msg)})
}

var _ = net.Listen
