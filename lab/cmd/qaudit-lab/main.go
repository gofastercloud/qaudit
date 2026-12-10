// Command qaudit-lab runs an instant pure-Go multi-protocol test harness for qaudit.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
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
	)

	flag.StringVar(&bindIP, "bind", "127.0.0.1", "IP address to bind lab listeners on")
	flag.IntVar(&portBase, "port-base", 0, "Base port offset (0 assigns OS ephemeral ports)")
	flag.BoolVar(&standardPorts, "standard-ports", false, "Bind each endpoint on its canonical standard port")
	flag.StringVar(&onlyCSV, "only", "", "Comma-separated subset of endpoint names to run")
	flag.StringVar(&writeTargets, "write-targets", "", "Write scannable target URIs to file for qaudit scan -f")
	flag.BoolVar(&jsonOut, "json", false, "Print JSON manifest of started endpoints to stdout")
	flag.DurationVar(&duration, "duration", 0, "Optional auto-exit duration (0 runs until SIGINT/SIGTERM)")
	flag.Parse()

	var only []string
	if strings.TrimSpace(onlyCSV) != "" {
		for _, part := range strings.Split(onlyCSV, ",") {
			if p := strings.TrimSpace(part); p != "" {
				only = append(only, p)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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
