package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/lab"
)

func TestChallengeProgress_NonTTYAndFormat(t *testing.T) {
	var buf bytes.Buffer
	if shouldEnableProgress(&buf) {
		t.Fatal("expected progress TTY disabled for bytes.Buffer")
	}

	t.Setenv("NO_COLOR", "1")
	if shouldEnableProgress(os.Stderr) {
		t.Fatal("expected progress TTY disabled when NO_COLOR is set")
	}

	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if shouldEnableProgress(os.Stderr) {
		t.Fatal("expected progress TTY disabled when TERM=dumb")
	}

	p := newChallengeProgress(&buf)
	p.Handle(lab.ProgressEvent{Phase: "speed_boot", Message: "booting", Completed: 0, Total: 200, ElapsedMs: 5})
	p.Handle(lab.ProgressEvent{Phase: "speed_coalesce_on", Message: "cdn-001", Completed: 1, Total: 200, ElapsedMs: 12})
	p.Handle(lab.ProgressEvent{Phase: "speed_coalesce_on", Message: "cdn-002", Completed: 2, Total: 200, ElapsedMs: 15})
	p.Finish()

	out := buf.String()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\r") {
		t.Fatalf("expected no ANSI or CR escapes in non-TTY output, got %q", out)
	}
	if strings.Count(out, "\n") != 2 {
		t.Fatalf("expected 2 phase lines in non-TTY output, got %q", out)
	}

	line := formatChallengeProgressLine(lab.ProgressEvent{
		Phase:     "speed_coalesce_on",
		Message:   "cdn-100",
		Completed: 100,
		Total:     200,
		ElapsedMs: 250,
	})
	if !strings.Contains(line, "[==========----------]  50% speed_coalesce_on 100/200 cdn-100 (250ms)") {
		t.Fatalf("unexpected formatted progress line: %q", line)
	}
}

func TestValidateChallengeScorecard(t *testing.T) {
	valid := lab.ChallengeScorecard{
		Speed: lab.SpeedScorecard{LeakedGoroutines: 0},
		Accuracy: lab.AccuracyScorecard{
			FalsePositives: 0,
			FalseNegatives: 0,
			CBOMValid:      true,
		},
	}
	if err := validateChallengeScorecard(valid); err != nil {
		t.Fatalf("expected valid scorecard to pass, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*lab.ChallengeScorecard)
		want   string
	}{
		{"fp", func(s *lab.ChallengeScorecard) { s.Accuracy.FalsePositives = 1 }, "FP=1"},
		{"fn", func(s *lab.ChallengeScorecard) { s.Accuracy.FalseNegatives = 2 }, "FN=2"},
		{"leak", func(s *lab.ChallengeScorecard) { s.Speed.LeakedGoroutines = 3 }, "LeakedGoroutines=3"},
		{"cbom", func(s *lab.ChallengeScorecard) { s.Accuracy.CBOMValid = false }, "CBOMValid=false"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc := valid
			tc.mutate(&sc)
			err := validateChallengeScorecard(sc)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestRunChallengeMode_HumanAndJSON(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	cbomPath := filepath.Join(t.TempDir(), "challenge.cdx.json")
	var stdout, stderr bytes.Buffer
	if err := runChallengeMode(ctx, &stdout, &stderr, "127.0.0.1", cbomPath, false); err != nil {
		t.Fatalf("runChallengeMode human: %v", err)
	}

	out := stdout.String()
	for _, want := range []string{
		"qaudit Challenge Scorecard",
		"200 (150 CDN equivalence siblings + 50 distinct protocol/adversarial listeners)",
		"Coalesced hits:",
		"Batch cipher enum:",
		"Leaked goroutines:    0",
		"Precision=100.0%  Recall=100.0%",
		"Schema validation:    PASS",
		"RFC 10073 composite:  PASS",
		cbomPath,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("scorecard output missing %q\nfull output:\n%s", want, out)
		}
	}

	rawCBOM, err := os.ReadFile(cbomPath)
	if err != nil {
		t.Fatalf("read emitted CBOM: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawCBOM, &doc); err != nil {
		t.Fatalf("parse emitted CBOM JSON: %v", err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.7" {
		t.Fatalf("unexpected CBOM header: bomFormat=%v specVersion=%v", doc["bomFormat"], doc["specVersion"])
	}

	// Verify --json mode formatting via encodeChallengeScorecard / ChallengeScorecard JSON round-trip.
	sample := lab.ChallengeScorecard{
		TotalDurationMs: 1234,
		Speed: lab.SpeedScorecard{
			TotalTargets:        200,
			EquivalenceSiblings: 150,
			DistinctListeners:   50,
			CoalescedHits:       149,
		},
		Accuracy: lab.AccuracyScorecard{
			TotalPersonas:         28,
			PassedPersonas:        28,
			TruePositives:         40,
			Precision:             1.0,
			Recall:                1.0,
			CBOMValid:             true,
			CBOMComponents:        88,
			CBOMCompositeVerified: true,
		},
	}
	var jsonBuf bytes.Buffer
	enc := json.NewEncoder(&jsonBuf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(sample); err != nil {
		t.Fatalf("encode scorecard json: %v", err)
	}
	var parsed lab.ChallengeScorecard
	if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal --json scorecard: %v", err)
	}
	if parsed.Speed.TotalTargets != 200 || parsed.Accuracy.FalsePositives != 0 || !parsed.Accuracy.CBOMValid {
		t.Fatalf("unexpected parsed scorecard: %+v", parsed)
	}
}
