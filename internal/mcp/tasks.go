package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ResourceRef is a JSON-schema-friendly MCP resource reference descriptor.
type ResourceRef struct {
	URI         string `json:"uri" jsonschema:"Resource URI (qaudit://scans/...)"`
	Name        string `json:"name" jsonschema:"Short resource name"`
	Title       string `json:"title,omitempty" jsonschema:"Human-readable resource title"`
	Description string `json:"description,omitempty" jsonschema:"Artifact description"`
	MIMEType    string `json:"mimeType,omitempty" jsonschema:"MIME media type"`
}

// TaskStatus aligns with io.modelcontextprotocol/tasks lifecycle states.
type TaskStatus string

const (
	TaskStatusWorking       TaskStatus = "working"
	TaskStatusInputRequired TaskStatus = "input_required"
	TaskStatusCompleted     TaskStatus = "completed"
	TaskStatusFailed        TaskStatus = "failed"
	TaskStatusCancelled     TaskStatus = "cancelled"
)

// DefaultSweepApprovalThreshold requires non-blocking input_required confirmation above 64 targets.
const DefaultSweepApprovalThreshold = 64

var (
	// ErrTaskNotFound is returned for missing tasks or tasks bound to another caller principal.
	ErrTaskNotFound = errors.New("task not found")
	// ErrInvalidRequestState indicates an expired, malformed, or tampered HMAC requestState token.
	ErrInvalidRequestState = errors.New("invalid requestState signature or task binding")
)

// TaskRecord captures durable task metadata and scan results scoped to a caller subject.
type TaskRecord struct {
	TaskID         string                `json:"taskId"`
	CallerSub      string                `json:"-"`
	Status         TaskStatus            `json:"status"`
	TTLMs          int64                 `json:"ttlMs"`
	PollIntervalMs int64                 `json:"pollIntervalMs"`
	CreatedAt      time.Time             `json:"createdAt"`
	ExpiresAt      time.Time             `json:"expiresAt"`
	TotalTargets   int                   `json:"totalTargets"`
	CompletedCount int                   `json:"completedTargets"`
	FindingsCount  int                   `json:"findingsCount"`
	RequestState   string                `json:"requestState,omitempty"`
	PromptMessage  string                `json:"promptMessage,omitempty"`
	Result         any           `json:"result,omitempty"`
	ResourceLinks  []ResourceRef `json:"resourceLinks,omitempty"`
	Error          string        `json:"error,omitempty"`
	PendingTargets []string              `json:"-"`
	PendingOpts    SweepRequestMeta      `json:"-"`
	cancelFn       context.CancelFunc
}

// SweepRequestMeta captures sweep parameters preserved across an input_required pause.
type SweepRequestMeta struct {
	ScanID   string
	Ports    []uint16
	Policies []string
	Timeout  time.Duration
	Gentle   bool
}

// TaskManager manages asynchronous io.modelcontextprotocol/tasks sweeps with caller-sub isolation.
type TaskManager struct {
	mu      sync.RWMutex
	hmacKey [32]byte
	tasks   map[string]*TaskRecord
}

// NewTaskManager constructs a TaskManager with a fresh 256-bit HMAC key.
func NewTaskManager() *TaskManager {
	tm := &TaskManager{
		tasks: make(map[string]*TaskRecord),
	}
	_, _ = rand.Read(tm.hmacKey[:])
	return tm
}

func newTaskID() string {
	var raw [32]byte // 256-bit entropy
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

type approvalClaims struct {
	TaskID    string `json:"tid"`
	CallerSub string `json:"sub"`
	Targets   int    `json:"cnt"`
	ExpUnix   int64  `json:"exp"`
}

func (tm *TaskManager) signRequestState(taskID, callerSub string, targetCount int, ttl time.Duration) string {
	claims := approvalClaims{
		TaskID:    taskID,
		CallerSub: callerSub,
		Targets:   targetCount,
		ExpUnix:   time.Now().UTC().Add(ttl).Unix(),
	}
	payload, _ := json.Marshal(claims)
	mac := hmac.New(sha256.New, tm.hmacKey[:])
	_, _ = mac.Write(payload)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (tm *TaskManager) verifyRequestState(token, expectedTaskID, expectedSub string) error {
	dot := -1
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			dot = i
			break
		}
	}
	if dot <= 0 || dot >= len(token)-1 {
		return ErrInvalidRequestState
	}
	payload, err := base64.RawURLEncoding.DecodeString(token[:dot])
	if err != nil {
		return ErrInvalidRequestState
	}
	sig, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	if err != nil {
		return ErrInvalidRequestState
	}
	mac := hmac.New(sha256.New, tm.hmacKey[:])
	_, _ = mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return ErrInvalidRequestState
	}
	var claims approvalClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ErrInvalidRequestState
	}
	if claims.TaskID != expectedTaskID || claims.CallerSub != expectedSub {
		return ErrInvalidRequestState
	}
	if time.Now().UTC().Unix() > claims.ExpUnix {
		return ErrInvalidRequestState
	}
	return nil
}

// CreateInputRequiredTask registers an unstarted sweep awaiting confirmation via tasks/update.
func (tm *TaskManager) CreateInputRequiredTask(callerSub string, targets []string, meta SweepRequestMeta, ttl time.Duration) *TaskRecord {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	now := time.Now().UTC()
	id := newTaskID()
	rec := &TaskRecord{
		TaskID:         id,
		CallerSub:      callerSub,
		Status:         TaskStatusInputRequired,
		TTLMs:          ttl.Milliseconds(),
		PollIntervalMs: 1000,
		CreatedAt:      now,
		ExpiresAt:      now.Add(ttl),
		TotalTargets:   len(targets),
		RequestState:   tm.signRequestState(id, callerSub, len(targets), ttl),
		PromptMessage:  fmt.Sprintf("Sweep expands to %d targets (threshold %d). Call tasks/update with requestState and approved=true to start.", len(targets), DefaultSweepApprovalThreshold),
		PendingTargets: append([]string(nil), targets...),
		PendingOpts:    meta,
	}
	tm.mu.Lock()
	tm.tasks[id] = rec
	tm.mu.Unlock()
	return cloneTaskRecord(rec)
}

// CreateWorkingTask registers an active background sweep task.
func (tm *TaskManager) CreateWorkingTask(callerSub string, totalTargets int, ttl time.Duration, cancelFn context.CancelFunc) *TaskRecord {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	now := time.Now().UTC()
	id := newTaskID()
	rec := &TaskRecord{
		TaskID:         id,
		CallerSub:      callerSub,
		Status:         TaskStatusWorking,
		TTLMs:          ttl.Milliseconds(),
		PollIntervalMs: 500,
		CreatedAt:      now,
		ExpiresAt:      now.Add(ttl),
		TotalTargets:   totalTargets,
		cancelFn:       cancelFn,
	}
	tm.mu.Lock()
	tm.tasks[id] = rec
	tm.mu.Unlock()
	return cloneTaskRecord(rec)
}

// TransitionToWorking transitions an input_required task into working after HMAC verification.
func (tm *TaskManager) TransitionToWorking(callerSub, taskID, requestState string, approved bool, runner func(ctx context.Context, rec *TaskRecord)) (*TaskRecord, error) {
	if err := tm.verifyRequestState(requestState, taskID, callerSub); err != nil {
		return nil, err
	}
	tm.mu.Lock()
	rec, ok := tm.tasks[taskID]
	if !ok || rec.CallerSub != callerSub {
		tm.mu.Unlock()
		return nil, ErrTaskNotFound
	}
	if rec.Status != TaskStatusInputRequired {
		snap := cloneTaskRecord(rec)
		tm.mu.Unlock()
		return snap, nil
	}
	if !approved {
		rec.Status = TaskStatusCancelled
		rec.RequestState = ""
		rec.Error = "operator declined sweep execution"
		snap := cloneTaskRecord(rec)
		tm.mu.Unlock()
		return snap, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	rec.Status = TaskStatusWorking
	rec.RequestState = ""
	rec.cancelFn = cancel
	snap := cloneTaskRecord(rec)
	// Preserve pending inputs for runner before releasing lock.
	pendingCopy := *rec
	tm.mu.Unlock()

	if runner != nil {
		runner(ctx, &pendingCopy)
	} else {
		cancel()
	}
	return snap, nil
}

// UpdateProgress advances completed target count while working.
func (tm *TaskManager) UpdateProgress(taskID string, completed, findings int) {
	tm.mu.Lock()
	if rec, ok := tm.tasks[taskID]; ok && rec.Status == TaskStatusWorking {
		rec.CompletedCount = completed
		rec.FindingsCount = findings
	}
	tm.mu.Unlock()
}

// Complete marks a working task completed and stores result + resource links.
func (tm *TaskManager) Complete(taskID string, findings int, result any, links []ResourceRef) {
	tm.mu.Lock()
	if rec, ok := tm.tasks[taskID]; ok && rec.Status == TaskStatusWorking {
		rec.Status = TaskStatusCompleted
		rec.CompletedCount = rec.TotalTargets
		rec.FindingsCount = findings
		rec.Result = result
		rec.ResourceLinks = append([]ResourceRef(nil), links...)
		rec.cancelFn = nil
	}
	tm.mu.Unlock()
}

// Fail marks a working task failed with an error summary.
func (tm *TaskManager) Fail(taskID string, err error) {
	tm.mu.Lock()
	if rec, ok := tm.tasks[taskID]; ok && rec.Status == TaskStatusWorking {
		if errors.Is(err, context.Canceled) {
			rec.Status = TaskStatusCancelled
		} else {
			rec.Status = TaskStatusFailed
		}
		rec.Error = err.Error()
		rec.cancelFn = nil
	}
	tm.mu.Unlock()
}

// GetTask fetches task status enforcing callerSub isolation and expiration pruning.
func (tm *TaskManager) GetTask(callerSub, taskID string) (*TaskRecord, error) {
	tm.mu.RLock()
	rec, ok := tm.tasks[taskID]
	if !ok || rec.CallerSub != callerSub {
		tm.mu.RUnlock()
		return nil, ErrTaskNotFound
	}
	if time.Now().UTC().After(rec.ExpiresAt) {
		tm.mu.RUnlock()
		return nil, ErrTaskNotFound
	}
	snap := cloneTaskRecord(rec)
	tm.mu.RUnlock()
	return snap, nil
}

// CancelTask cooperatively cancels an in-flight or awaiting task belonging to callerSub.
func (tm *TaskManager) CancelTask(callerSub, taskID string) (*TaskRecord, error) {
	tm.mu.Lock()
	rec, ok := tm.tasks[taskID]
	if !ok || rec.CallerSub != callerSub {
		tm.mu.Unlock()
		return nil, ErrTaskNotFound
	}
	if rec.cancelFn != nil {
		rec.cancelFn()
		rec.cancelFn = nil
	}
	if rec.Status == TaskStatusWorking || rec.Status == TaskStatusInputRequired {
		rec.Status = TaskStatusCancelled
		rec.RequestState = ""
	}
	snap := cloneTaskRecord(rec)
	tm.mu.Unlock()
	return snap, nil
}

func cloneTaskRecord(rec *TaskRecord) *TaskRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.PendingTargets = nil
	cp.cancelFn = nil
	if len(rec.ResourceLinks) > 0 {
		cp.ResourceLinks = append([]ResourceRef(nil), rec.ResourceLinks...)
	}
	return &cp
}
