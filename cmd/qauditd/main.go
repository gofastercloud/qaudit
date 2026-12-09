package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gofastercloud/qaudit/internal/api"
	"github.com/gofastercloud/qaudit/internal/mcp"
	"github.com/gofastercloud/qaudit/internal/preflight"
	"github.com/gofastercloud/qaudit/internal/rpc"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/intel"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy"
	"github.com/gofastercloud/qaudit/pkg/transport"
	"github.com/gofastercloud/qaudit/pkg/vuln/compiler"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
)

// Version is overridden at link time via -ldflags "-X main.Version=...".
var Version = "2026.12.0-dev"

type correlatorHolder struct {
	mu      sync.RWMutex
	matcher *vulnengine.Matcher
}

func (h *correlatorHolder) Get() *vulnengine.Matcher {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.matcher
}

func (h *correlatorHolder) Set(m *vulnengine.Matcher) {
	h.mu.Lock()
	h.matcher = m
	h.mu.Unlock()
}

func (h *correlatorHolder) CorrelateResult(targetIP netip.Addr, targetPort uint16, fqdn string, tx *model.ProtocolTranscript, fp *model.FingerprintResult) ([]model.VulnFinding, string, error) {
	m := h.Get()
	if m == nil {
		var zero *vulnengine.Matcher
		return zero.CorrelateResult(targetIP, targetPort, fqdn, tx, fp)
	}
	return m.CorrelateResult(targetIP, targetPort, fqdn, tx, fp)
}

func main() {
	scrubGODEBUGEnv()

	var (
		listenAddr   = flag.String("listen", "127.0.0.1:8443", "REST+SSE HTTP/2 bind address")
		mcpHTTP      = flag.String("mcp-http", "", "Optional MCP Streamable HTTP bind address (e.g. 127.0.0.1:8090)")
		mcpToken     = flag.String("mcp-bearer-token", "", "Static bearer token required for --mcp-http")
		allowUnauth  = flag.Bool("allow-unauthenticated", false, "Allow unauthenticated non-loopback --mcp-http (unsafe)")
		grpcAddr     = flag.String("grpc-addr", "", "Optional gRPC bind address")
		rpcUnix      = flag.String("rpc-unix", "", "Optional JSON-RPC 2.0 Unix domain socket path")
		rpcStdio     = flag.Bool("rpc-stdio", false, "Serve JSON-RPC 2.0 over stdin/stdout")
		dbPath       = flag.String("db", "qauditd.db", "bbolt historical scan database path")
		qdbPath      = flag.String("qdb", "", "Path to compiled vulndb.qdb")
		vrpPath      = flag.String("vrp", "", "Path to RPKI VRP rpki.json")
		sslblPath    = flag.String("sslbl", "", "Path to offline abuse.ch SSLBL sslblacklist.csv")
		ctTail       = flag.String("ct-tail", "", "Optional CT Static/RFC6962 log monitoring URL to tail")
		policiesRaw  = flag.String("policies", strings.Join(policy.DefaultPolicies, ","), "Comma-separated compliance policies")
		timeout      = flag.Duration("timeout", 3*time.Second, "Per-probe network timeout")
		concurrency  = flag.Int("concurrency", 32, "Maximum concurrent target probes")
		offline      = flag.Bool("offline", false, "Disable live DNS/fallback enrichment and remote daily vuln sync")
		gentle       = flag.Bool("gentle", false, "Enable gentle per-IP concurrency throttling")
		kevURL       = flag.String("kev-url", compiler.CISAKEVFeedURL, "CISA KEV feed URL for daily 13:45 UTC sync")
		epssURL      = flag.String("epss-url", compiler.EmpiricalSecurityEPSSURL, "EPSS CSV.gz URL for daily 13:45 UTC sync")
		noUI         = flag.Bool("no-ui", false, "Disable the embedded self-hosted web interface on --listen")
	)
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	pf := preflight.Check()
	for _, w := range pf.Warnings {
		logger.Warn("preflight warning", "detail", w)
	}

	store, err := api.OpenStore(*dbPath)
	if err != nil {
		logger.Error("failed opening bbolt store", "path", *dbPath, "err", err)
		os.Exit(1)
	}
	defer store.Close()

	holder := &correlatorHolder{}
	if *qdbPath != "" {
		m, err := vulnengine.OpenQDBFile(*qdbPath)
		if err != nil {
			logger.Error("failed opening vulndb.qdb", "path", *qdbPath, "err", err)
			os.Exit(1)
		}
		holder.Set(m)
	}

	var vrpTable *intel.VRPTable
	if *vrpPath != "" {
		vt, err := intel.LoadVRPFile(*vrpPath)
		if err != nil {
			logger.Error("failed loading VRP file", "path", *vrpPath, "err", err)
			os.Exit(1)
		}
		vrpTable = vt
	}

	var sslblStore *intel.SSLBLStore
	if *sslblPath != "" {
		st, err := intel.LoadSSLBLFile(*sslblPath)
		if err != nil {
			logger.Error("failed loading SSLBL file", "path", *sslblPath, "err", err)
			os.Exit(1)
		}
		sslblStore = st
	}

	var policies []string
	for _, p := range strings.Split(*policiesRaw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			policies = append(policies, p)
		}
	}

	scanner, err := engine.NewScanner(engine.Config{
		Timeout:        *timeout,
		Concurrency:    *concurrency,
		Offline:        *offline,
		Gentle:         *gentle,
		Policies:       policies,
		VulnCorrelator: holder,
		VRPTable:       vrpTable,
		SSLBL:          sslblStore,
	})
	if err != nil {
		logger.Error("failed initializing scanner", "err", err)
		os.Exit(1)
	}
	defer scanner.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	apiSrv := api.NewServer(Version, scanner, store)
	apiSrv.Correlator = holder
	if *noUI {
		apiSrv.UIHandler = nil
	}

	rpcHandler := &rpc.Handler{
		Version: Version,
		Scanner: scanner,
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)

	// Optional MCP Streamable HTTP server
	if *mcpHTTP != "" {
		mcpSrv := mcp.NewServer(mcp.Config{
			Version:         Version,
			VulnMatcher:     holder.Get(),
			DefaultTimeout:  *timeout,
			DefaultPolicies: policies,
			Logger:          logger,
		})
		mcpHandler, err := mcpSrv.HTTPHandler(mcp.HTTPOptions{
			BindAddress:          *mcpHTTP,
			StaticBearerToken:    *mcpToken,
			AllowUnauthenticated: *allowUnauth,
			JSONResponse:         true,
			Logger:               logger,
		})
		if err != nil {
			logger.Error("failed configuring MCP HTTP handler", "err", err)
			os.Exit(1)
		}
		apiSrv.MCPHandler = mcpHandler

		if *mcpHTTP != "mount" {
			lc := transport.NewHardenedListenConfig()
			ln, err := lc.Listen(ctx, "tcp", *mcpHTTP)
			if err != nil {
				logger.Error("failed binding MCP HTTP listener", "addr", *mcpHTTP, "err", err)
				os.Exit(1)
			}
			httpSrv := &http.Server{
				Handler:           mcpHandler,
				ReadHeaderTimeout: 5 * time.Second,
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				go func() {
					<-ctx.Done()
					shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					_ = httpSrv.Shutdown(shutCtx)
				}()
				logger.Info("MCP Streamable HTTP listening", "addr", ln.Addr().String())
				if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
					errCh <- fmt.Errorf("mcp-http: %w", err)
				}
			}()
		}
	}

	// Primary HTTP/2 REST + SSE server
	if *listenAddr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info("REST/SSE HTTP/2 listening", "addr", *listenAddr, "ui_enabled", !*noUI)
			if err := apiSrv.ListenAndServe(ctx, *listenAddr); err != nil {
				errCh <- fmt.Errorf("rest-api: %w", err)
			}
		}()
	}

	// Optional gRPC server
	if *grpcAddr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info("gRPC listening", "addr", *grpcAddr)
			if err := rpc.ServeGRPC(ctx, *grpcAddr, rpcHandler); err != nil && ctx.Err() == nil {
				errCh <- fmt.Errorf("grpc: %w", err)
			}
		}()
	}

	// Optional Unix Domain Socket JSON-RPC 2.0 server
	if *rpcUnix != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info("JSON-RPC Unix socket listening", "path", *rpcUnix)
			if err := rpcHandler.ListenAndServeUnix(ctx, *rpcUnix); err != nil && ctx.Err() == nil {
				errCh <- fmt.Errorf("rpc-unix: %w", err)
			}
		}()
	}

	// Optional stdio JSON-RPC 2.0 server
	if *rpcStdio {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := rpcHandler.ServeStream(ctx, os.Stdin, os.Stdout); err != nil && ctx.Err() == nil {
				errCh <- fmt.Errorf("rpc-stdio: %w", err)
			}
		}()
	}

	// Optional CT log tailer
	if *ctTail != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runCTTailLoop(ctx, *ctTail, logger)
		}()
	}

	// Daily 13:45 UTC vulnerability sync + retroactive ReevaluateKEV
	if !*offline {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runDailyVulnSyncLoop(ctx, *qdbPath, *kevURL, *epssURL, holder, store, logger)
		}()
	}

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		logger.Error("daemon listener failed", "err", err)
		stop()
	}

	wg.Wait()
}

func scrubGODEBUGEnv() {
	for _, entry := range preflight.ScrubRemovedGODEBUG(os.Environ()) {
		if strings.HasPrefix(entry, "GODEBUG=") {
			_ = os.Setenv("GODEBUG", strings.TrimPrefix(entry, "GODEBUG="))
			return
		}
	}
}

func next1345UTC(now time.Time) time.Time {
	u := now.UTC()
	target := time.Date(u.Year(), u.Month(), u.Day(), 13, 45, 0, 0, time.UTC)
	if !target.After(u) {
		target = target.Add(24 * time.Hour)
	}
	return target
}

func runDailyVulnSyncLoop(
	ctx context.Context,
	qdbPath, kevURL, epssURL string,
	holder *correlatorHolder,
	store *api.Store,
	logger *slog.Logger,
) {
	client := &http.Client{Timeout: 60 * time.Second}
	for {
		nextRun := next1345UTC(time.Now().UTC())
		wait := time.Until(nextRun)
		logger.Info("scheduled daily vuln sync", "next_utc", nextRun.Format(time.RFC3339))

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		syncOnce(ctx, client, qdbPath, kevURL, epssURL, holder, store, logger)
	}
}

func syncOnce(
	ctx context.Context,
	client *http.Client,
	qdbPath, kevURL, epssURL string,
	holder *correlatorHolder,
	store *api.Store,
	logger *slog.Logger,
) {
	kevFeed, err := compiler.FetchKEVFeed(ctx, client, kevURL)
	if err != nil {
		logger.Warn("daily KEV fetch failed", "err", err)
		return
	}
	epssDS, err := compiler.FetchEPSSGzip(ctx, client, epssURL)
	if err != nil {
		logger.Warn("daily EPSS fetch failed", "err", err)
	}

	var rules []compiler.BuildInputRule
	for _, k := range kevFeed.Vulnerabilities {
		flags := compiler.FlagIsKEV
		if strings.EqualFold(k.ForensicTriage, "Yes") {
			flags |= compiler.FlagForensicHold
		}
		if strings.EqualFold(k.KnownRansomwareCampaignUse, "Known") {
			flags |= compiler.FlagRansomware
		}
		var epssScore, epssPct float64
		if epssDS != nil {
			if rec, ok := epssDS.Scores[k.CVEID]; ok {
				epssScore = rec.Score
				epssPct = rec.Percentile
			}
		}
		prod := strings.ToLower(strings.TrimSpace(k.Product))
		vend := strings.ToLower(strings.TrimSpace(k.VendorProject))
		if prod == "" {
			prod = "unknown"
		}
		rules = append(rules, compiler.BuildInputRule{
			Ecosystem:  prod,
			Vendor:     vend,
			Product:    prod,
			MinVersion: "0",
			MaxVersion: "9999",
			Flags:      flags,
			CVEID:      k.CVEID,
			EPSSScore:  epssScore,
			EPSSPct:    epssPct,
			CWEs:       k.CWEs,
			SourceName: "CISA-KEV",
			KEV: &model.KEVMetadata{
				CatalogVersion:             kevFeed.CatalogVersion,
				DateAdded:                  k.DateAdded,
				DueDate:                    k.DueDate,
				RequiredAction:             k.RequiredAction,
				KnownRansomwareCampaignUse: k.KnownRansomwareCampaignUse,
				ForensicTriageRequired:     strings.EqualFold(k.ForensicTriage, "Yes"),
			},
		})
	}

	epssModel, epssDate := "v2026.06.15", time.Now().UTC().Format("2006-01-02")
	if epssDS != nil {
		epssModel = epssDS.ModelVersion
		if epssDS.ScoreDate != "" {
			epssDate = epssDS.ScoreDate
		}
	}
	raw, err := compiler.CompileQDB(time.Now().UTC(), kevFeed.CatalogVersion, epssModel, epssDate, rules)
	if err != nil {
		logger.Warn("daily QDB compile failed", "err", err)
		return
	}
	if qdbPath != "" {
		if err := intel.AtomicWriteFile(qdbPath, bytes.NewReader(raw), func(tmp string) error {
			_, err := vulnengine.OpenQDBFile(tmp)
			return err
		}); err != nil {
			logger.Warn("daily QDB atomic write failed", "err", err)
			return
		}
	}
	m, err := vulnengine.NewMatcherFromQDBBytes(raw)
	if err != nil {
		logger.Warn("daily QDB reload failed", "err", err)
		return
	}
	holder.Set(m)

	if store != nil {
		updated, newlyKEV, err := store.ReevaluateKEV(holder)
		if err != nil {
			logger.Warn("retroactive ReevaluateKEV failed", "err", err)
			return
		}
		logger.Info("daily vuln sync + ReevaluateKEV completed",
			"kev_catalog", kevFeed.CatalogVersion,
			"updated_scans", updated,
			"newly_kev_active", newlyKEV,
		)
	}
}

func runCTTailLoop(ctx context.Context, targetURL string, logger *slog.Logger) {
	tailer := intel.NewCTTailer(&http.Client{Timeout: 15 * time.Second})
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	poll := func() {
		if cp, err := tailer.FetchStaticCTCheckpoint(ctx, targetURL); err == nil {
			logger.Info("ct-tail checkpoint", "origin", cp.Origin, "size", cp.N)
			return
		}
		if size, err := tailer.FetchLegacySTH(ctx, targetURL); err == nil {
			logger.Info("ct-tail legacy STH", "url", targetURL, "tree_size", size)
		}
	}

	poll()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}
