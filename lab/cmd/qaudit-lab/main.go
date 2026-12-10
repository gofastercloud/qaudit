// Command qaudit-lab runs an instant pure-Go multi-protocol test harness for qaudit.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/gofastercloud/qaudit/lab"
)

func main() {
	var (
		bindIP        string
		portBase      int
		standardPorts bool
		onlyCSV       string
		writeTargets  string
		jsonOut       bool
		duration      time.Duration
		challenge     bool
		cbomOut       string
	)

	flag.StringVar(&bindIP, "bind", "127.0.0.1", "IP address to bind lab listeners on")
	flag.IntVar(&portBase, "port-base", 0, "Base port offset (0 assigns OS ephemeral ports)")
	flag.BoolVar(&standardPorts, "standard-ports", false, "Bind each endpoint on its canonical standard port")
	flag.StringVar(&onlyCSV, "only", "", "Comma-separated subset of endpoint names to run")
	flag.StringVar(&writeTargets, "write-targets", "", "Write scannable target URIs to file for qaudit scan -f")
	flag.BoolVar(&jsonOut, "json", false, "Print JSON output to stdout")
	flag.DurationVar(&duration, "duration", 0, "Optional auto-exit duration (0 runs until SIGINT/SIGTERM)")
	flag.BoolVar(&challenge, "challenge", false, "Run the 200-target speed challenge and 28-persona accuracy matrix")
	flag.StringVar(&cbomOut, "cbom-out", "", "Write schema-validated CycloneDX 1.7.2 CBOM JSON to path")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if challenge {
		if err := runChallengeMode(ctx, os.Stdout, os.Stderr, bindIP, cbomOut, jsonOut); err != nil {
			fmt.Fprintf(os.Stderr, "qaudit-lab: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var only []string
	if strings.TrimSpace(onlyCSV) != "" {
		for _, part := range strings.Split(onlyCSV, ",") {
			if p := strings.TrimSpace(part); p != "" {
				only = append(only, p)
			}
		}
	}

	started := time.Now()
	harness, err := lab.Start(ctx, lab.Config{
		BindIP:        bindIP,
		PortBase:      portBase,
		StandardPorts: standardPorts,
		Only:          only,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "qaudit-lab: %v\n", err)
		os.Exit(1)
	}
	defer harness.Close()
	elapsed := time.Since(started)

	if writeTargets != "" {
		if err := harness.WriteTargets(writeTargets); err != nil {
			fmt.Fprintf(os.Stderr, "qaudit-lab: write targets: %v\n", err)
			os.Exit(1)
		}
	}

	eps := harness.Endpoints()
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(eps); err != nil {
			fmt.Fprintf(os.Stderr, "qaudit-lab: encode json: %v\n", err)
			os.Exit(1)
		}
	} else {
		fmt.Printf("qaudit-lab ready in %s (%d endpoints on %s)\n\n", elapsed.Round(time.Millisecond), len(eps), bindIP)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tGROUP\tPROTO\tURI\tNOTES")
		for _, ep := range eps {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", ep.Name, ep.Group, ep.Protocol, ep.URI, ep.Notes)
		}
		_ = tw.Flush()

		fmt.Println()
		fmt.Println("Note: wireguard-stealth silently drops unauthenticated UDP probes by design.")
		if writeTargets != "" {
			fmt.Printf("Targets written to %s\n", writeTargets)
			fmt.Printf("  qaudit scan --offline -f %s\n", writeTargets)
			fmt.Printf("  qaudit scan --offline -f %s --format cbom17 -o lab-cbom.json\n", writeTargets)
		} else {
			uris := harness.TargetURIs()
			if len(uris) > 0 {
				fmt.Printf("  qaudit scan --offline %s\n", strings.Join(uris, " "))
				fmt.Printf("  qaudit scan --offline --format cbom17 -o lab-cbom.json %s\n", strings.Join(uris, " "))
			}
		}
	}

	if duration > 0 {
		timer := time.NewTimer(duration)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		return
	}

	<-ctx.Done()
}

func defaultCBOMOutputPath() string {
	return filepath.Join(os.TempDir(), "qaudit-challenge-cbom.cdx.json")
}

func runChallengeMode(ctx context.Context, stdout, stderr io.Writer, bindIP, cbomOut string, jsonOut bool) error {
	if strings.TrimSpace(cbomOut) == "" {
		cbomOut = defaultCBOMOutputPath()
	}

	progress := newChallengeProgress(stderr)
	sc, err := lab.RunFullChallenge(ctx, lab.ChallengeConfig{
		BindIP:         bindIP,
		CBOMOutputPath: cbomOut,
		OnProgress:     progress.Handle,
	})
	progress.Finish()
	if err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sc); err != nil {
			return fmt.Errorf("encode challenge scorecard: %w", err)
		}
	} else {
		renderChallengeScorecard(stdout, sc, cbomOut)
	}

	return validateChallengeScorecard(sc)
}

func validateChallengeScorecard(sc lab.ChallengeScorecard) error {
	var failures []string
	if sc.Accuracy.FalsePositives > 0 {
		failures = append(failures, fmt.Sprintf("FP=%d (>0)", sc.Accuracy.FalsePositives))
	}
	if sc.Accuracy.FalseNegatives > 0 {
		failures = append(failures, fmt.Sprintf("FN=%d (>0)", sc.Accuracy.FalseNegatives))
	}
	if sc.Speed.LeakedGoroutines > 0 {
		failures = append(failures, fmt.Sprintf("LeakedGoroutines=%d (>0)", sc.Speed.LeakedGoroutines))
	}
	if !sc.Accuracy.CBOMValid {
		failures = append(failures, "CBOMValid=false")
	}
	if len(failures) > 0 {
		return fmt.Errorf("challenge gate failed: %s", strings.Join(failures, ", "))
	}
	return nil
}

func renderChallengeScorecard(w io.Writer, sc lab.ChallengeScorecard, cbomOut string) {
	sp := sc.Speed
	ac := sc.Accuracy

	fmt.Fprintln(w, "qaudit Challenge Scorecard (200-Target Speed + 28-Persona Accuracy)")
	fmt.Fprintln(w, "====================================================================")
	fmt.Fprintf(w, "Total wall time:      %d ms\n\n", sc.TotalDurationMs)

	fmt.Fprintln(w, "1. Speed & Coalescing (200 Loopback Targets)")
	fmt.Fprintln(w, "--------------------------------------------")
	fmt.Fprintf(w, "Targets:              %d (%d CDN equivalence siblings + %d distinct protocol/adversarial listeners)\n",
		sp.TotalTargets, sp.EquivalenceSiblings, sp.DistinctListeners)
	fmt.Fprintf(w, "Wall time:            %d ms (--coalesce) vs %d ms (--no-coalesce)  [%.2fx speedup]\n",
		sp.CoalescedTotalWallMs, sp.UncoalescedTotalWallMs, sp.SpeedupRatio)
	fmt.Fprintf(w, "Coalesced hits:       %d/%d siblings\n", sp.CoalescedHits, sp.EquivalenceSiblings)
	fmt.Fprintf(w, "Batch cipher enum:    %d handshakes for %d suites (vs %d naive)\n",
		sp.CipherBatchHandshakes, sp.CipherBatchSuiteCount, sp.CipherBatchNaiveBaseline)
	fmt.Fprintf(w, "Latency (p50 / p95):  %d ms / %d ms (--coalesce) vs %d ms / %d ms (--no-coalesce)\n",
		sp.CoalescedP50Ms, sp.CoalescedP95Ms, sp.UncoalescedP50Ms, sp.UncoalescedP95Ms)
	fmt.Fprintf(w, "Memory & allocs:      %d allocs (%s) vs %d allocs (%s)\n",
		sp.CoalescedAllocs, formatBytes(sp.CoalescedHeapAllocBytes),
		sp.UncoalescedAllocs, formatBytes(sp.UncoalescedHeapAllocBytes))
	fmt.Fprintf(w, "Leaked goroutines:    %d (baseline=%d, after_tarpit=%d, after_cancel=%d)\n\n",
		sp.LeakedGoroutines, sp.GoroutineBaseline, sp.GoroutineAfterTarpit, sp.GoroutineAfterCancel)

	fmt.Fprintf(w, "2. Adversarial Ground-Truth Accuracy (%d Personas)\n", ac.TotalPersonas)
	fmt.Fprintln(w, "---------------------------------------------------")
	fmt.Fprintf(w, "Summary:              %d/%d passed | TP=%d  FP=%d  FN=%d | Precision=%.1f%%  Recall=%.1f%%\n\n",
		ac.PassedPersonas, ac.TotalPersonas, ac.TruePositives, ac.FalsePositives, ac.FalseNegatives,
		ac.Precision*100, ac.Recall*100)

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PERSONA\tCATEGORY\tPROTO\tTP/FP/FN\tSTATUS\tMS")
	for _, p := range ac.Personas {
		status := "PASS"
		if !p.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%d/%d\t%s\t%d\n",
			p.Name, p.Category, p.Protocol, p.TruePositives, p.FalsePositives, p.FalseNegatives, status, p.DurationMs)
	}
	_ = tw.Flush()
	fmt.Fprintln(w)

	cbomStatus := "FAIL"
	if ac.CBOMValid {
		cbomStatus = "PASS"
	}
	compositeStatus := "FAIL"
	if ac.CBOMCompositeVerified {
		compositeStatus = "PASS"
	}
	fmt.Fprintln(w, "3. CycloneDX 1.7.2 CBOM Verification")
	fmt.Fprintln(w, "------------------------------------")
	fmt.Fprintf(w, "Schema validation:    %s\n", cbomStatus)
	fmt.Fprintf(w, "Components:           %d\n", ac.CBOMComponents)
	fmt.Fprintf(w, "RFC 10073 composite:  %s (ML-DSA combiner + dependsOn)\n", compositeStatus)
	fmt.Fprintf(w, "CBOM output path:     %s\n", cbomOut)
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
