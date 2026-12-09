package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/internal/ai"
	"github.com/gofastercloud/qaudit/pkg/model"
)

func (s *Server) aiManager() *ai.Manager {
	if s.AIManager != nil {
		return s.AIManager
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.AIManager == nil {
		s.AIManager = ai.NewDefaultManager()
	}
	return s.AIManager
}

func (s *Server) handleGetAISettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.aiManager().GetSettings(r.Context()))
}

func (s *Server) handleUpdateAISettings(w http.ResponseWriter, r *http.Request) {
	var req ai.UpdateSettingsRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	view, err := s.aiManager().UpdateSettings(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleTestAI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Provider ai.ProviderID `json:"provider"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	res := s.aiManager().TestConnection(ctx, body.Provider)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAIChat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ScanID   string        `json:"scan_id"`
		Provider ai.ProviderID `json:"provider"`
		Messages []ai.Message  `json:"messages"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if len(body.Messages) == 0 {
		writeError(w, http.StatusBadRequest, "messages required")
		return
	}

	var scanPtr *model.ScanResult
	if scanID := strings.TrimSpace(body.ScanID); scanID != "" {
		res, ok := s.loadResult(scanID)
		if !ok {
			writeError(w, http.StatusNotFound, "scan not found")
			return
		}
		scanPtr = &res
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	req := ai.ChatRequest{
		Provider: body.Provider,
		ScanID:   strings.TrimSpace(body.ScanID),
		Messages: body.Messages,
		Scan:     scanPtr,
	}

	provider, modelName, err := s.aiManager().StreamChat(r.Context(), req, func(text string) error {
		select {
		case <-r.Context().Done():
			return r.Context().Err()
		default:
		}
		writeSSEEvent(w, flusher, "delta", map[string]string{"text": text})
		return nil
	})

	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		writeSSEEvent(w, flusher, "error", map[string]string{"error": err.Error()})
		return
	}
	writeSSEEvent(w, flusher, "done", map[string]string{
		"provider": string(provider),
		"model":    modelName,
	})
}

func writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, event string, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
	if flusher != nil {
		flusher.Flush()
	}
}
