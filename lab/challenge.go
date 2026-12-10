package lab

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// ProgressEvent reports live progress from RunSpeedChallenge, RunAccuracyChallenge,
// or RunFullChallenge to an optional UI callback.
type ProgressEvent struct {
	Phase     string `json:"phase"`
	Message   string `json:"message"`
	Completed int    `json:"completed"`
	Total     int    `json:"total"`
	ElapsedMs int64  `json:"elapsed_ms"`
}

// ChallengeConfig configures the deterministic in-process speed and accuracy challenges.
type ChallengeConfig struct {
	BindIP         string
	Timeout        time.Duration
	Concurrency    int
	MaxConnsPerIP  int
	CBOMOutputPath string
	OnProgress     func(ProgressEvent)
}

func (c ChallengeConfig) normalized() (ChallengeConfig, error) {
	out := c
	out.BindIP = strings.TrimSpace(out.BindIP)
	if out.BindIP == "" {
		out.BindIP = "127.0.0.1"
	}
	if net.ParseIP(out.BindIP) == nil {
		return ChallengeConfig{}, fmt.Errorf("lab: invalid bind IP %q", out.BindIP)
	}
	if out.Timeout <= 0 {
		out.Timeout = 400 * time.Millisecond
	}
	if out.Concurrency <= 0 {
		out.Concurrency = 32
	}
	if out.MaxConnsPerIP <= 0 {
		out.MaxConnsPerIP = 128
	}
	return out, nil
}

func (c ChallengeConfig) emit(phase, msg string, completed, total int, started time.Time) {
	if c.OnProgress == nil {
		return
	}
	c.OnProgress(ProgressEvent{
		Phase:     phase,
		Message:   msg,
		Completed: completed,
		Total:     total,
		ElapsedMs: time.Since(started).Milliseconds(),
	})
}

// SpeedScorecard captures measured performance, coalescing, O(K) batch cipher
// enumeration, memory allocation, and goroutine leak metrics across 200 targets.
type SpeedScorecard struct {
	TotalTargets              int     `json:"total_targets"`
	EquivalenceSiblings       int     `json:"equivalence_siblings"`
	DistinctListeners         int     `json:"distinct_listeners"`
	CoalescedTotalWallMs      int64   `json:"coalesced_total_wall_ms"`
	UncoalescedTotalWallMs    int64   `json:"uncoalesced_total_wall_ms"`
	SpeedupRatio              float64 `json:"speedup_ratio"`
	CoalescedP50Ms            int64   `json:"coalesced_p50_ms"`
	CoalescedP95Ms            int64   `json:"coalesced_p95_ms"`
	UncoalescedP50Ms          int64   `json:"uncoalesced_p50_ms"`
	UncoalescedP95Ms          int64   `json:"uncoalesced_p95_ms"`
	CoalescedHits             int     `json:"coalesced_hits"`
	CoalescedAllocs           uint64  `json:"coalesced_allocs"`
	CoalescedHeapAllocBytes   uint64  `json:"coalesced_heap_alloc_bytes"`
	UncoalescedAllocs         uint64  `json:"uncoalesced_allocs"`
	UncoalescedHeapAllocBytes uint64  `json:"uncoalesced_heap_alloc_bytes"`
	CipherBatchSuiteCount     int     `json:"cipher_batch_suite_count"`
	CipherBatchHandshakes     int     `json:"cipher_batch_handshakes"`
	CipherBatchNaiveBaseline  int     `json:"cipher_batch_naive_baseline"`
	GoroutineBaseline         int     `json:"goroutine_baseline"`
	GoroutineAfterTarpit      int     `json:"goroutine_after_tarpit"`
	GoroutineAfterCancel      int     `json:"goroutine_after_cancel"`
	LeakedGoroutines          int     `json:"leaked_goroutines"`
}

// PersonaResult records the ground-truth evaluation of one adversarial wire persona.
type PersonaResult struct {
	Name           string   `json:"name"`
	Category       string   `json:"category"`
	Protocol       string   `json:"protocol"`
	TargetURI      string   `json:"target_uri"`
	ExpectedRules  []string `json:"expected_rules,omitempty"`
	ForbiddenRules []string `json:"forbidden_rules,omitempty"`
	ObservedRules  []string `json:"observed_rules,omitempty"`
	ObservedCVEs   []string `json:"observed_cves,omitempty"`
	TruePositives  int      `json:"true_positives"`
	FalsePositives int      `json:"false_positives"`
	FalseNegatives int      `json:"false_negatives"`
	Passed         bool     `json:"passed"`
	FailureReason  string   `json:"failure_reason,omitempty"`
	DurationMs     int64    `json:"duration_ms"`
}

// AccuracyScorecard captures precision, recall, and CycloneDX 1.7.2 CBOM validation
// across the adversarial persona matrix.
type AccuracyScorecard struct {
	TotalPersonas         int             `json:"total_personas"`
	PassedPersonas        int             `json:"passed_personas"`
	TruePositives         int             `json:"true_positives"`
	FalsePositives        int             `json:"false_positives"`
	FalseNegatives        int             `json:"false_negatives"`
	Precision             float64         `json:"precision"`
	Recall                float64         `json:"recall"`
	CBOMValid             bool            `json:"cbom_valid"`
	CBOMComponents        int             `json:"cbom_components"`
	CBOMCompositeVerified bool            `json:"cbom_composite_verified"`
	CBOMBytes             []byte          `json:"-"`
	Personas              []PersonaResult `json:"personas"`
}

// ChallengeScorecard combines the 200-target speed challenge and the 20+ persona
// adversarial accuracy matrix.
type ChallengeScorecard struct {
	Speed           SpeedScorecard    `json:"speed"`
	Accuracy        AccuracyScorecard `json:"accuracy"`
	TotalDurationMs int64             `json:"total_duration_ms"`
}

// RunFullChallenge executes both the 200-target speed/coalescing challenge and the
// adversarial accuracy matrix, optionally writing the validated CycloneDX 1.7.2 CBOM.
func RunFullChallenge(ctx context.Context, cfg ChallengeConfig) (ChallengeScorecard, error) {
	started := time.Now()
	norm, err := cfg.normalized()
	if err != nil {
		return ChallengeScorecard{}, err
	}

	speed, err := RunSpeedChallenge(ctx, norm)
	if err != nil {
		return ChallengeScorecard{}, fmt.Errorf("speed challenge: %w", err)
	}

	accuracy, err := RunAccuracyChallenge(ctx, norm)
	if err != nil {
		return ChallengeScorecard{}, fmt.Errorf("accuracy challenge: %w", err)
	}

	if norm.CBOMOutputPath != "" && len(accuracy.CBOMBytes) > 0 {
		if err := os.WriteFile(norm.CBOMOutputPath, accuracy.CBOMBytes, 0o600); err != nil {
			return ChallengeScorecard{}, fmt.Errorf("write CBOM %s: %w", norm.CBOMOutputPath, err)
		}
	}

	norm.emit("done", "full challenge completed", 1, 1, started)
	return ChallengeScorecard{
		Speed:           speed,
		Accuracy:        accuracy,
		TotalDurationMs: time.Since(started).Milliseconds(),
	}, nil
}

// challengeServer manages ephemeral loopback TCP and UDP listeners for challenge runs.
type challengeServer struct {
	mu      sync.Mutex
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closers []io.Closer
}

func newChallengeServer(ctx context.Context) (*challengeServer, context.Context) {
	cctx, cancel := context.WithCancel(ctx)
	return &challengeServer{cancel: cancel}, cctx
}

func (s *challengeServer) addCloser(c io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closers = append(s.closers, c)
}

func (s *challengeServer) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.wg.Wait()
		return
	}
	s.closed = true
	closers := append([]io.Closer(nil), s.closers...)
	s.mu.Unlock()

	if s.cancel != nil {
		s.cancel()
	}
	for _, c := range closers {
		_ = c.Close()
	}
	s.wg.Wait()
}

func (s *challengeServer) serveTCP(ctx context.Context, bindIP string, handle func(net.Conn)) (uint16, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return 0, err
	}
	s.addCloser(ln)

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return 0, err
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return 0, err
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer c.Close()
				select {
				case <-ctx.Done():
					return
				default:
				}
				handle(c)
			}(conn)
		}
	}()

	return uint16(port), nil
}

func (s *challengeServer) listenUDP(ctx context.Context, bindIP string, handle func(net.PacketConn, net.Addr, []byte)) (uint16, error) {
	pc, err := net.ListenPacket("udp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return 0, err
	}
	s.addCloser(pc)

	_, portStr, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		return 0, err
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return 0, err
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 8192)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			handle(pc, addr, pkt)
		}
	}()

	return uint16(port), nil
}
