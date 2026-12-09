package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
)

// JobStatus represents the lifecycle state of a queued single-target scan request.
type JobStatus string

const (
	JobStatusQueued    JobStatus = "queued"
	JobStatusRunning   JobStatus = "running"
	JobStatusCompleted JobStatus = "completed"
	JobStatusFailed    JobStatus = "failed"
	JobStatusCancelled JobStatus = "cancelled"
)

// JobSummary holds compact outcome counters for queue and history views.
type JobSummary struct {
	TotalFindings     int            `json:"total_findings"`
	MaxSeverity       model.Severity `json:"max_severity,omitempty"`
	DurationMs        int64          `json:"duration_ms"`
	VulnCount         int            `json:"vuln_count"`
	ActiveKEVCount    int            `json:"active_kev_count"`
	TargetCount       int            `json:"target_count"`
	Services          []string       `json:"services,omitempty"`
	EvaluatedPolicies []string       `json:"evaluated_policies,omitempty"`
}

// ScanJob tracks a single queued domain or IP scan request.
type ScanJob struct {
	ID                string      `json:"id"`
	Target            string      `json:"target"`
	Port              uint16      `json:"port"`
	Discover          bool        `json:"discover,omitempty"`
	DiscoverTimeoutMs int         `json:"discover_timeout_ms,omitempty"`
	Policies          []string    `json:"policies,omitempty"`
	Status            JobStatus   `json:"status"`
	Position          int         `json:"position,omitempty"`
	CreatedAt         time.Time   `json:"created_at"`
	StartedAt         *time.Time  `json:"started_at,omitempty"`
	CompletedAt       *time.Time  `json:"completed_at,omitempty"`
	ScanID            string      `json:"scan_id,omitempty"`
	ScanIDs           []string    `json:"scan_ids,omitempty"`
	Error             string      `json:"error,omitempty"`
	Summary           *JobSummary `json:"summary,omitempty"`
}

// scanQueue manages FIFO execution of single-target scan jobs and broadcasts SSE updates.
type scanQueue struct {
	mu      sync.Mutex
	jobs    map[string]*ScanJob
	order   []string // chronological creation order
	pending []string // FIFO queue of job IDs awaiting execution
	notify  chan struct{}
	seq     atomic.Uint64

	subMu       sync.Mutex
	subscribers map[chan ScanJob]struct{}

	startOnce sync.Once
	stopCh    chan struct{}
	stopOnce  sync.Once
	ctx       context.Context
	ctxCancel context.CancelFunc
}

const maxFinishedJobs = 200

func newScanQueue() *scanQueue {
	ctx, cancel := context.WithCancel(context.Background())
	return &scanQueue{
		jobs:        make(map[string]*ScanJob),
		notify:      make(chan struct{}, 1),
		subscribers: make(map[chan ScanJob]struct{}),
		stopCh:      make(chan struct{}),
		ctx:         ctx,
		ctxCancel:   cancel,
	}
}

func (q *scanQueue) ensureWorker(s *Server) {
	q.startOnce.Do(func() {
		go q.workerLoop(s)
	})
}

func (q *scanQueue) stop() {
	q.stopOnce.Do(func() {
		if q.ctxCancel != nil {
			q.ctxCancel()
		}
		close(q.stopCh)
	})
}

func (q *scanQueue) subscribe() (chan ScanJob, func()) {
	ch := make(chan ScanJob, 32)
	q.subMu.Lock()
	q.subscribers[ch] = struct{}{}
	q.subMu.Unlock()
	return ch, func() {
		q.subMu.Lock()
		delete(q.subscribers, ch)
		q.subMu.Unlock()
	}
}

func (q *scanQueue) broadcast(job ScanJob) {
	q.subMu.Lock()
	for ch := range q.subscribers {
		select {
		case ch <- job:
		default:
		}
	}
	q.subMu.Unlock()
}

func (q *scanQueue) enqueue(target string, port uint16) ScanJob {
	return q.enqueueWithOptions(target, port, false, 0, nil)
}

func (q *scanQueue) enqueueWithOptions(target string, port uint16, discover bool, discoverTimeoutMs int, policies []string) ScanJob {
	id := fmt.Sprintf("job-%d-%d", time.Now().UTC().UnixMilli(), q.seq.Add(1))
	now := time.Now().UTC()
	job := &ScanJob{
		ID:                id,
		Target:            target,
		Port:              port,
		Discover:          discover,
		DiscoverTimeoutMs: discoverTimeoutMs,
		Policies:          append([]string(nil), policies...),
		Status:            JobStatusQueued,
		CreatedAt:         now,
	}

	q.mu.Lock()
	q.jobs[id] = job
	q.order = append(q.order, id)
	q.pending = append(q.pending, id)
	job.Position = len(q.pending)
	snap := cloneJob(job)
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}

	q.broadcast(snap)
	return snap
}

func (q *scanQueue) cancel(id string) (ScanJob, int, error) {
	q.mu.Lock()
	job, ok := q.jobs[id]
	if !ok {
		q.mu.Unlock()
		return ScanJob{}, http.StatusNotFound, errors.New("job not found")
	}
	if job.Status != JobStatusQueued {
		status := job.Status
		q.mu.Unlock()
		return ScanJob{}, http.StatusConflict, fmt.Errorf("cannot cancel job in %s state", status)
	}
	now := time.Now().UTC()
	job.Status = JobStatusCancelled
	job.Position = 0
	job.CompletedAt = &now
	for i, pid := range q.pending {
		if pid == id {
			q.pending = append(q.pending[:i], q.pending[i+1:]...)
			break
		}
	}
	q.recomputePositionsLocked()
	snap := cloneJob(job)
	pendingSnaps := q.snapshotPendingLocked()
	q.pruneFinishedLocked()
	q.mu.Unlock()

	q.broadcast(snap)
	for _, ps := range pendingSnaps {
		q.broadcast(ps)
	}
	return snap, http.StatusOK, nil
}

func (q *scanQueue) get(id string) (ScanJob, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.recomputePositionsLocked()
	job, ok := q.jobs[id]
	if !ok {
		return ScanJob{}, false
	}
	return cloneJob(job), true
}

func (q *scanQueue) list() ([]ScanJob, int, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.recomputePositionsLocked()
	out := make([]ScanJob, 0, len(q.order))
	var queued, running int
	for i := len(q.order) - 1; i >= 0; i-- {
		job := q.jobs[q.order[i]]
		if job == nil {
			continue
		}
		switch job.Status {
		case JobStatusQueued:
			queued++
		case JobStatusRunning:
			running++
		}
		out = append(out, cloneJob(job))
	}
	return out, queued, running
}

func (q *scanQueue) recomputePositionsLocked() {
	for i, id := range q.pending {
		if job, ok := q.jobs[id]; ok && job.Status == JobStatusQueued {
			job.Position = i + 1
		}
	}
}

func (q *scanQueue) snapshotPendingLocked() []ScanJob {
	if len(q.pending) == 0 {
		return nil
	}
	snaps := make([]ScanJob, 0, len(q.pending))
	for _, id := range q.pending {
		if job, ok := q.jobs[id]; ok && job.Status == JobStatusQueued {
			snaps = append(snaps, cloneJob(job))
		}
	}
	return snaps
}

func (q *scanQueue) pruneFinishedLocked() {
	finished := 0
	for _, id := range q.order {
		if job, ok := q.jobs[id]; ok && isFinishedStatus(job.Status) {
			finished++
		}
	}
	if finished <= maxFinishedJobs {
		return
	}
	toDrop := finished - maxFinishedJobs
	kept := make([]string, 0, len(q.order)-toDrop)
	for _, id := range q.order {
		job, ok := q.jobs[id]
		if !ok {
			continue
		}
		if toDrop > 0 && isFinishedStatus(job.Status) {
			delete(q.jobs, id)
			toDrop--
			continue
		}
		kept = append(kept, id)
	}
	q.order = kept
}

func isFinishedStatus(st JobStatus) bool {
	return st == JobStatusCompleted || st == JobStatusFailed || st == JobStatusCancelled
}

func (q *scanQueue) dequeueNext() (*ScanJob, []ScanJob, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.pending) > 0 {
		id := q.pending[0]
		q.pending = q.pending[1:]
		job, ok := q.jobs[id]
		if !ok || job.Status != JobStatusQueued {
			continue
		}
		now := time.Now().UTC()
		job.Status = JobStatusRunning
		job.Position = 0
		job.StartedAt = &now
		q.recomputePositionsLocked()
		return job, q.snapshotPendingLocked(), true
	}
	return nil, nil, false
}

func (q *scanQueue) workerLoop(s *Server) {
	for {
		select {
		case <-q.stopCh:
			return
		default:
		}

		job, pendingSnaps, ok := q.dequeueNext()
		if !ok {
			select {
			case <-q.stopCh:
				return
			case <-q.notify:
				continue
			}
		}

		q.mu.Lock()
		runningSnap := cloneJob(job)
		q.mu.Unlock()
		q.broadcast(runningSnap)
		for _, ps := range pendingSnaps {
			q.broadcast(ps)
		}

		q.executeJob(s, job)
	}
}

func (q *scanQueue) executeJob(s *Server, job *ScanJob) {
	if s.Scanner == nil {
		q.finishFailed(job, "scanner not configured")
		return
	}

	baseCtx := q.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, 90*time.Second)
	defer cancel()

	var targets []model.Target
	var err error
	policies := append([]string(nil), job.Policies...)
	if job.Discover {
		opts := engine.DiscoverOptions{}
		if job.DiscoverTimeoutMs > 0 {
			opts.Timeout = time.Duration(job.DiscoverTimeoutMs) * time.Millisecond
		}
		targets, err = s.discoverServices(ctx, job.Target, opts)
		if err != nil {
			q.finishFailed(job, err.Error())
			return
		}
		if len(targets) == 0 {
			q.finishFailed(job, "no services discovered for target")
			return
		}
		if len(policies) == 0 {
			policies = []string{"auto"}
		}
	} else {
		targets, err = engine.ExpandTargets(ctx, []string{job.Target}, []uint16{job.Port}, nil)
		if err != nil {
			q.finishFailed(job, err.Error())
			return
		}
		if len(targets) == 0 {
			q.finishFailed(job, "no targets resolved for input")
			return
		}
	}

	var results []model.ScanResult
	for res := range s.Scanner.ScanAllWithPolicies(ctx, targets, policies) {
		s.saveResult(res)
		results = append(results, res)
	}
	if len(results) == 0 {
		q.finishFailed(job, "no scan results generated")
		return
	}

	scanIDs := make([]string, 0, len(results))
	svcSeen := make(map[string]bool)
	polSeen := make(map[string]bool)
	summary := &JobSummary{
		TargetCount: len(results),
		MaxSeverity: model.SeverityInfo,
	}
	maxRank := -1
	for _, r := range results {
		scanIDs = append(scanIDs, r.ScanID)
		summary.TotalFindings += r.Summary.TotalFindings
		summary.DurationMs += r.Summary.DurationMs
		summary.VulnCount += len(r.Vulnerabilities)
		if r.Service != nil && r.Service.Role != "" {
			role := string(r.Service.Role)
			if !svcSeen[role] {
				svcSeen[role] = true
				summary.Services = append(summary.Services, role)
			}
		}
		for _, p := range r.EvaluatedPolicies {
			if !polSeen[p] {
				polSeen[p] = true
				summary.EvaluatedPolicies = append(summary.EvaluatedPolicies, p)
			}
		}
		for _, v := range r.Vulnerabilities {
			if v.KEV != nil && !v.Suppressed {
				summary.ActiveKEVCount++
			}
		}
		if rank := model.SeverityRank(r.Summary.MaxSeverity); rank > maxRank {
			maxRank = rank
			summary.MaxSeverity = r.Summary.MaxSeverity
		}
	}

	now := time.Now().UTC()
	q.mu.Lock()
	job.Status = JobStatusCompleted
	job.CompletedAt = &now
	job.ScanID = results[0].ScanID
	job.ScanIDs = scanIDs
	job.Summary = summary
	snap := cloneJob(job)
	q.pruneFinishedLocked()
	q.mu.Unlock()

	s.appendEvent(results[0].ScanID, fmt.Sprintf("completed targets=%d", len(results)))
	q.broadcast(snap)
}

func (q *scanQueue) finishFailed(job *ScanJob, errMsg string) {
	now := time.Now().UTC()
	q.mu.Lock()
	job.Status = JobStatusFailed
	job.CompletedAt = &now
	job.Error = strings.TrimSpace(errMsg)
	snap := cloneJob(job)
	q.pruneFinishedLocked()
	q.mu.Unlock()
	q.broadcast(snap)
}

func cloneJob(j *ScanJob) ScanJob {
	cp := *j
	if j.StartedAt != nil {
		t := *j.StartedAt
		cp.StartedAt = &t
	}
	if j.CompletedAt != nil {
		t := *j.CompletedAt
		cp.CompletedAt = &t
	}
	if len(j.Policies) > 0 {
		cp.Policies = append([]string(nil), j.Policies...)
	}
	if len(j.ScanIDs) > 0 {
		cp.ScanIDs = append([]string(nil), j.ScanIDs...)
	}
	if j.Summary != nil {
		sum := *j.Summary
		if len(j.Summary.Services) > 0 {
			sum.Services = append([]string(nil), j.Summary.Services...)
		}
		if len(j.Summary.EvaluatedPolicies) > 0 {
			sum.EvaluatedPolicies = append([]string(nil), j.Summary.EvaluatedPolicies...)
		}
		cp.Summary = &sum
	}
	return cp
}

// parseSingleTarget validates that raw represents a single domain name or IP address
// (with an optional :port suffix or explicit port parameter). CIDR ranges, URIs with paths,
// and multi-target strings are rejected.
func parseSingleTarget(raw string, explicitPort uint16) (string, uint16, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("target domain or IP is required")
	}
	if strings.ContainsAny(s, " \t\r\n,;") {
		return "", 0, errors.New("enter a single domain name or IP address")
	}
	if strings.Contains(s, "://") {
		return "", 0, errors.New("enter a bare domain name or IP address without a URL scheme")
	}
	if strings.Contains(s, "/") {
		return "", 0, errors.New("CIDR ranges and URL paths are not supported; enter a single domain or IP")
	}

	port := explicitPort
	host := s

	// Handle bare IPv4 or IPv6 first.
	if addr, err := netip.ParseAddr(s); err == nil {
		if port == 0 {
			port = 443
		}
		return addr.Unmap().String(), port, nil
	}

	// Handle bracketed IPv6 without port (e.g. [::1]).
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if addr, err := netip.ParseAddr(inner); err == nil {
			if port == 0 {
				port = 443
			}
			return addr.Unmap().String(), port, nil
		}
		return "", 0, errors.New("invalid IPv6 address or host:port syntax")
	}

	// Handle host:port or [ipv6]:port.
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		pn, perr := strconv.Atoi(pStr)
		if perr != nil || pn < 1 || pn > 65535 {
			return "", 0, fmt.Errorf("invalid port %q (expected 1-65535)", pStr)
		}
		host = h
		if port == 0 {
			port = uint16(pn)
		}
	} else if strings.Contains(s, ":") {
		return "", 0, errors.New("invalid IPv6 address or host:port syntax")
	}

	if port == 0 {
		port = 443
	}

	// Re-check if extracted host is an IP.
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String(), port, nil
	}

	// Validate domain / hostname (RFC 1123 labels).
	if !isValidHostname(host) {
		return "", 0, fmt.Errorf("invalid domain name or IP address %q", raw)
	}
	return strings.TrimSuffix(strings.ToLower(host), "."), port, nil
}

func isValidHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') ||
				c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

type enqueueReq struct {
	Target            string   `json:"target"`
	Port              uint16   `json:"port,omitempty"`
	Discover          bool     `json:"discover,omitempty"`
	DiscoverTimeoutMs int      `json:"discover_timeout_ms,omitempty"`
	Policies          []string `json:"policies,omitempty"`
}

func (s *Server) handleEnqueueScan(w http.ResponseWriter, r *http.Request) {
	var req enqueueReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	host, port, err := parseSingleTarget(req.Target, req.Port)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.queue.ensureWorker(s)
	job := s.queue.enqueueWithOptions(host, port, req.Discover, req.DiscoverTimeoutMs, req.Policies)
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) handleListQueue(w http.ResponseWriter, _ *http.Request) {
	jobs, queued, running := s.queue.list()
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs":          jobs,
		"queued_count":  queued,
		"running_count": running,
	})
}

func (s *Server) handleGetQueueJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, ok := s.queue.get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleCancelQueueJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, status, err := s.queue.cancel(id)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleQueueEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, _ := w.(http.Flusher)

	ch, unsub := s.queue.subscribe()
	defer unsub()

	jobs, queued, running := s.queue.list()
	snapBytes, _ := json.Marshal(map[string]any{
		"jobs":          jobs,
		"queued_count":  queued,
		"running_count": running,
	})
	_, _ = fmt.Fprintf(w, "event: queue_snapshot\ndata: %s\n\n", snapBytes)
	if flusher != nil {
		flusher.Flush()
	}

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.queue.stopCh:
			return
		case job := <-ch:
			b, _ := json.Marshal(job)
			_, _ = fmt.Fprintf(w, "event: job_updated\ndata: %s\n\n", b)
			if flusher != nil {
				flusher.Flush()
			}
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}
