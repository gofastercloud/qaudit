package lab_test

import (
	"context"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/lab"
)

func TestChallengeSpeedAndCoalescing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sc, err := lab.RunSpeedChallenge(ctx, lab.ChallengeConfig{
		Timeout:       500 * time.Millisecond,
		Concurrency:   32,
		MaxConnsPerIP: 128,
	})
	if err != nil {
		t.Fatalf("RunSpeedChallenge: %v", err)
	}

	t.Logf("SpeedScorecard: targets=%d (siblings=%d, distinct=%d) coalesced_ms=%d uncoalesced_ms=%d speedup=%.2fx p50=%dms/%dms p95=%dms/%dms hits=%d cipher_batch=%d/%d(naive=%d) leaked_goroutines=%d",
		sc.TotalTargets, sc.EquivalenceSiblings, sc.DistinctListeners,
		sc.CoalescedTotalWallMs, sc.UncoalescedTotalWallMs, sc.SpeedupRatio,
		sc.CoalescedP50Ms, sc.UncoalescedP50Ms,
		sc.CoalescedP95Ms, sc.UncoalescedP95Ms,
		sc.CoalescedHits,
		sc.CipherBatchHandshakes, sc.CipherBatchSuiteCount, sc.CipherBatchNaiveBaseline,
		sc.LeakedGoroutines,
	)

	if sc.TotalTargets != 200 {
		t.Fatalf("expected 200 targets, got %d", sc.TotalTargets)
	}
	if sc.CoalescedHits < 149 {
		t.Fatalf("expected CoalescedHits >= 149 for 150 CDN siblings, got %d", sc.CoalescedHits)
	}
	if sc.CoalescedTotalWallMs >= sc.UncoalescedTotalWallMs {
		t.Fatalf("expected coalesced wall (%dms) < uncoalesced wall (%dms)", sc.CoalescedTotalWallMs, sc.UncoalescedTotalWallMs)
	}
	if sc.CipherBatchSuiteCount != 6 {
		t.Fatalf("expected 6 cipher suites, got %d", sc.CipherBatchSuiteCount)
	}
	if sc.CipherBatchHandshakes > 12 {
		t.Fatalf("expected O(K) batch cipher enumeration <= 12 handshakes, got %d", sc.CipherBatchHandshakes)
	}
	if sc.LeakedGoroutines != 0 {
		t.Fatalf("expected 0 leaked goroutines, got %d (baseline=%d afterTarpit=%d afterCancel=%d)",
			sc.LeakedGoroutines, sc.GoroutineBaseline, sc.GoroutineAfterTarpit, sc.GoroutineAfterCancel)
	}
}

func TestChallengeAccuracyMatrix(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ac, err := lab.RunAccuracyChallenge(ctx, lab.ChallengeConfig{
		Timeout:       800 * time.Millisecond,
		Concurrency:   16,
		MaxConnsPerIP: 128,
	})
	if err != nil {
		t.Fatalf("RunAccuracyChallenge: %v", err)
	}

	t.Logf("AccuracyScorecard: personas=%d/%d TP=%d FP=%d FN=%d Precision=%.2f%% Recall=%.2f%% CBOMValid=%v CBOMComponents=%d CompositeVerified=%v",
		ac.PassedPersonas, ac.TotalPersonas, ac.TruePositives, ac.FalsePositives, ac.FalseNegatives,
		ac.Precision*100, ac.Recall*100, ac.CBOMValid, ac.CBOMComponents, ac.CBOMCompositeVerified,
	)

	for _, p := range ac.Personas {
		if !p.Passed {
			t.Errorf("persona %s failed: %s (observedRules=%v observedCVEs=%v)", p.Name, p.FailureReason, p.ObservedRules, p.ObservedCVEs)
		}
	}

	if ac.TotalPersonas < 22 {
		t.Fatalf("expected >= 22 personas, got %d", ac.TotalPersonas)
	}
	if ac.FalsePositives != 0 || ac.FalseNegatives != 0 {
		t.Fatalf("expected FP=0 and FN=0, got FP=%d FN=%d", ac.FalsePositives, ac.FalseNegatives)
	}
	if ac.Precision != 1.0 || ac.Recall != 1.0 {
		t.Fatalf("expected Precision=1.0 and Recall=1.0, got %.4f / %.4f", ac.Precision, ac.Recall)
	}
	if !ac.CBOMValid {
		t.Fatalf("expected CycloneDX 1.7.2 CBOM to pass schema validation")
	}
	if !ac.CBOMCompositeVerified {
		t.Fatalf("expected RFC 10073 composite combiner + dependsOn in CycloneDX 1.7.2 CBOM")
	}
}

func BenchmarkChallenge200Targets(b *testing.B) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for b.Loop() {
		sc, err := lab.RunSpeedChallenge(ctx, lab.ChallengeConfig{
			Timeout:       200 * time.Millisecond,
			Concurrency:   32,
			MaxConnsPerIP: 128,
		})
		if err != nil {
			b.Fatalf("RunSpeedChallenge: %v", err)
		}
		if sc.CoalescedHits < 149 {
			b.Fatalf("expected CoalescedHits >= 149, got %d", sc.CoalescedHits)
		}
	}
}
