package main

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/internal/api"
	"github.com/gofastercloud/qaudit/internal/mcp"
	"github.com/gofastercloud/qaudit/internal/preflight"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/intel"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
	"github.com/gofastercloud/qaudit/pkg/pki/truststore"
	"github.com/gofastercloud/qaudit/pkg/policy"
	"github.com/gofastercloud/qaudit/pkg/transport"
	"github.com/gofastercloud/qaudit/pkg/vuln/compiler"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
	"github.com/spf13/cobra"
)

// Version is overridden at link time via -ldflags "-X main.Version=...".
var Version = "2026.12.0-dev"

const (
	exitOK            = 0
	exitPolicyFailure = 1
	exitConfigError   = 2
	exitRuntimeError  = 3
)

type cliError struct {
	code int
	err  error
}

func (e *cliError) Error() string { return e.err.Error() }
func (e *cliError) Unwrap() error { return e.err }

func newCLIError(code int, err error) error {
	return &cliError{code: code, err: err}
}

type ioStreams struct {
	in  io.Reader
	out io.Writer
	err io.Writer
}

func main() {
	scrubCurrentEnv()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := runCLI(ctx, os.Args[1:], ioStreams{in: os.Stdin, out: os.Stdout, err: os.Stderr})
	os.Exit(code)
}

func scrubCurrentEnv() {
	for _, entry := range preflight.ScrubRemovedGODEBUG(os.Environ()) {
		if strings.HasPrefix(entry, "GODEBUG=") {
			_ = os.Setenv("GODEBUG", strings.TrimPrefix(entry, "GODEBUG="))
			return
		}
	}
}

func runCLI(ctx context.Context, args []string, streams ioStreams) int {
	root := newRootCmd(streams)
	root.SetArgs(args)
	root.SetIn(streams.in)
	root.SetOut(streams.out)
	root.SetErr(streams.err)
	root.SilenceErrors = true
	root.SilenceUsage = true

	if err := root.ExecuteContext(ctx); err != nil {
		var ce *cliError
		if errors.As(err, &ce) {
			if ce.err != nil {
				fmt.Fprintln(streams.err, "error:", ce.err)
			}
			return ce.code
		}
		fmt.Fprintln(streams.err, "error:", err)
		return exitConfigError
	}
	return exitOK
}

func newRootCmd(streams ioStreams) *cobra.Command {
	var launchUI bool
	root := &cobra.Command{
		Use:   "qaudit",
		Short: "qaudit — Post-Quantum & Cryptographic Compliance Scanner",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if launchUI {
				return execUI(cmd.Context(), defaultUIFlags(), streams)
			}
			return cmd.Help()
		},
	}
	root.Flags().BoolVar(&launchUI, "ui", false, "Launch the self-hosted web interface and local API")
	root.AddCommand(
		newScanCmd(streams),
		newUICmd(streams),
		newCTCmd(streams),
		newDiffCmd(streams),
		newMCPCmd(streams),
		newDBCmd(streams),
		newPreflightCmd(streams),
		newVersionCmd(streams),
	)
	return root
}

type scanFlags struct {
	ports            []int
	policies         []string
	format           string
	tlp              string
	qdbPath          string
	vrpPath          string
	sslblPath        string
	gentle           bool
	offline          bool
	discover         bool
	discoverTimeout  time.Duration
	timeout          time.Duration
	concurrency      int
	proxyURL         string
	sendProxyV2      bool
	sendProxyV2Local bool
	quicChaosProbe   bool
	aiaChase         bool
	failOnKEV        bool
	failOnSeverity   string
	outputPath       string
}

func newScanCmd(streams ioStreams) *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "scan [flags] <target>...",
		Short: "Probe TLS/QUIC/DTLS/SSH/IKEv2 endpoints and evaluate compliance & CVE/KEV posture",
		Long: `Probe TLS, QUIC, DTLS, SSH, and IKEv2 endpoints for post-quantum readiness,
cryptographic compliance, and known CVE/KEV exposure.

By default, qaudit scans TCP/443 with policies cabf-2026,chrome-164,nist-ir-8547
so CI pipelines and qaudit diff remain fast and deterministic.

Service Discovery (--discover):
  Pass --discover to opt in to lightweight, non-authenticating service discovery
  across a curated port list:
    - TCP: 443, 8443 (HTTPS / SSL-VPN), 22 (SSH), 5432 (PostgreSQL),
           3306 (MySQL), 1433 (MSSQL), 1521, 2484 (Oracle), 27017 (MongoDB),
           25, 587 (SMTP)
    - UDP: 443 (QUIC / DTLS), 500, 4500 (IKEv2)
  For broad port scanning beyond this curated list, use integrations/nmap/qaudit.nse.
  When --discover is set without an explicit --policy flag, qaudit automatically
  selects --policy auto so each discovered service is evaluated against appropriate
  technical policies (for example, omitting WebPKI browser rules for SSH, VPNs,
  databases, and mail servers). Combine with a jurisdiction pack such as
  --policy auto,asd-ism-2030 when a specific regulatory baseline is required.

Deliberate Exclusions:
  WireGuard (UDP/51820) is intentionally excluded from --discover because
  Noise_IKpsk2 is cryptographically silent to unauthenticated packets and
  indistinguishable from a closed or firewalled UDP port.`,
		Example: `  # Default deterministic HTTPS scan (port 443, WebPKI + NIST IR 8547)
  qaudit scan example.com

  # Opt-in service discovery with automatic service-scoped policy selection
  qaudit scan --discover vpn.example.com

  # Discovery with an explicit regulatory jurisdiction baseline
  qaudit scan --discover --policy auto,asd-ism-2030 gateway.example.com

  # Zero-extra-packet classification on an explicit SSH or database endpoint
  qaudit scan --policy auto ssh://bastion.example.com:22`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if f.discover && !cmd.Flags().Changed("policy") {
				f.policies = []string{"auto"}
			}
			return execScan(cmd.Context(), args, f, streams)
		},
	}
	cmd.Flags().IntSliceVar(&f.ports, "ports", []int{443}, "Default target ports when omitted in target spec")
	cmd.Flags().StringSliceVar(&f.policies, "policy", []string{"cabf-2026", "chrome-164", "nist-ir-8547"}, "Compliance policy profiles to evaluate (supports 'auto' or 'auto,<jurisdiction>')")
	cmd.Flags().StringVar(&f.format, "format", "table", "Output format: table|json|ndjson|cbom|cbom17|sarif|openvex")
	cmd.Flags().StringVar(&f.tlp, "tlp", "", "TLP classification for CycloneDX 1.7 CBOM: CLEAR|GREEN|AMBER|RED")
	cmd.Flags().StringVar(&f.qdbPath, "qdb", "", "Path to compiled vulndb.qdb")
	cmd.Flags().StringVar(&f.vrpPath, "vrp", "", "Path to RPKI VRP rpki.json file")
	cmd.Flags().StringVar(&f.sslblPath, "sslbl", "", "Path to offline abuse.ch SSLBL sslblacklist.csv file")
	cmd.Flags().BoolVar(&f.gentle, "gentle", false, "Throttle per-IP concurrency to GentleMaxConnsPerIP (2)")
	cmd.Flags().BoolVar(&f.offline, "offline", false, "Disable live DNS and fallback enrichment queries")
	cmd.Flags().BoolVar(&f.discover, "discover", false, "Opt in to lightweight service discovery across a curated port list (excludes UDP/51820 WireGuard)")
	cmd.Flags().DurationVar(&f.discoverTimeout, "discover-timeout", engine.DefaultDiscoverTimeout, "Per-probe timeout for --discover")
	cmd.Flags().DurationVar(&f.timeout, "timeout", 3*time.Second, "Per-probe network timeout")
	cmd.Flags().IntVar(&f.concurrency, "concurrency", 32, "Maximum concurrent target scans")
	cmd.Flags().StringVar(&f.proxyURL, "proxy", "", "SOCKS5 or HTTP CONNECT proxy URL")
	cmd.Flags().BoolVar(&f.sendProxyV2, "send-proxy-v2", false, "Prepend HAProxy PROXY protocol v2 header")
	cmd.Flags().BoolVar(&f.sendProxyV2Local, "send-proxy-v2-local", false, "Prepend HAProxy PROXY protocol v2 LOCAL header")
	cmd.Flags().BoolVar(&f.quicChaosProbe, "quic-chaos-probe", false, "Enable QUIC out-of-order Initial CRYPTO ChaosProbe")
	cmd.Flags().BoolVar(&f.aiaChase, "aia-chase", false, "Chase X.509 AIA caIssuers URLs with SSRF guardrails")
	cmd.Flags().BoolVar(&f.failOnKEV, "fail-on-kev", false, "Exit with code 3 if any active CISA KEV vulnerability is matched")
	cmd.Flags().StringVar(&f.failOnSeverity, "fail-on-severity", "", "Exit with code 1 if max finding severity >= threshold (INFO|LOW|MEDIUM|HIGH|CRITICAL)")
	cmd.Flags().StringVarP(&f.outputPath, "output", "o", "", "Write output to file instead of stdout")
	return cmd
}

func execScan(ctx context.Context, args []string, f scanFlags, streams ioStreams) error {
	if len(args) == 0 {
		return newCLIError(exitConfigError, errors.New("at least one target is required"))
	}
	if f.sendProxyV2 && f.sendProxyV2Local {
		return newCLIError(exitConfigError, errors.New("--send-proxy-v2 and --send-proxy-v2-local are mutually exclusive"))
	}
	if !isValidScanFormat(f.format) {
		return newCLIError(exitConfigError, fmt.Errorf("invalid --format %q (expected table|json|ndjson|cbom|cbom17|sarif|openvex)", f.format))
	}
	tlpVal, err := parseTLP(f.tlp)
	if err != nil {
		return newCLIError(exitConfigError, err)
	}
	failSevRank := -1
	if f.failOnSeverity != "" {
		r, ok := parseSeverityThreshold(f.failOnSeverity)
		if !ok {
			return newCLIError(exitConfigError, fmt.Errorf("invalid --fail-on-severity %q", f.failOnSeverity))
		}
		failSevRank = r
	}

	ports := make([]uint16, 0, len(f.ports))
	for _, p := range f.ports {
		if p < 1 || p > 65535 {
			return newCLIError(exitConfigError, fmt.Errorf("invalid port %d", p))
		}
		ports = append(ports, uint16(p))
	}
	if len(ports) == 0 {
		ports = []uint16{443}
	}

	var targets []model.Target
	if f.discover {
		discDialer, derr := transport.NewUltraFastDialer(transport.DialOptions{
			Timeout:  f.discoverTimeout,
			Gentle:   f.gentle,
			ProxyURL: f.proxyURL,
		})
		if derr != nil {
			return newCLIError(exitConfigError, derr)
		}
		for _, host := range args {
			discovered, derr := engine.DiscoverServices(ctx, discDialer, host, engine.DiscoverOptions{
				Timeout: f.discoverTimeout,
				Gentle:  f.gentle,
			})
			if derr != nil {
				return newCLIError(exitRuntimeError, fmt.Errorf("discover %s: %w", host, derr))
			}
			if len(discovered) == 0 {
				fmt.Fprintf(streams.err, "warning: no services discovered on %s\n", host)
				continue
			}
			targets = append(targets, discovered...)
		}
		if len(targets) == 0 {
			return newCLIError(exitRuntimeError, errors.New("no services discovered on any target"))
		}
	} else {
		var err error
		targets, err = engine.ExpandTargets(ctx, args, ports, nil)
		if err != nil {
			return newCLIError(exitConfigError, err)
		}
		if len(targets) == 0 {
			return newCLIError(exitConfigError, errors.New("no targets expanded from input"))
		}
	}
	for i := range targets {
		if f.sendProxyV2Local {
			targets[i].ProxyProto = "v2-local"
		} else if f.sendProxyV2 {
			targets[i].ProxyProto = "v2"
		}
		if f.quicChaosProbe {
			if targets[i].Tags == nil {
				targets[i].Tags = make(map[string]string)
			}
			targets[i].Tags["quic_chaos_probe"] = "true"
		}
	}

	var correlator engine.VulnCorrelator
	if f.qdbPath != "" {
		m, err := vulnengine.OpenQDBFile(f.qdbPath)
		if err != nil {
			return newCLIError(exitRuntimeError, fmt.Errorf("open qdb %s: %w", f.qdbPath, err))
		}
		correlator = m
	}

	var vrpTable *intel.VRPTable
	if f.vrpPath != "" {
		vt, err := intel.LoadVRPFile(f.vrpPath)
		if err != nil {
			return newCLIError(exitRuntimeError, fmt.Errorf("load vrp %s: %w", f.vrpPath, err))
		}
		vrpTable = vt
	}

	var sslblStore *intel.SSLBLStore
	if f.sslblPath != "" {
		st, err := intel.LoadSSLBLFile(f.sslblPath)
		if err != nil {
			return newCLIError(exitRuntimeError, fmt.Errorf("load sslbl %s: %w", f.sslblPath, err))
		}
		sslblStore = st
	}

	var postHooks []engine.PostProbeHook
	if f.aiaChase {
		postHooks = append(postHooks, func(hctx context.Context, res *model.ScanResult) {
			if res.Transcript.TLS == nil || len(res.Transcript.TLS.Certificates) == 0 {
				return
			}
			leafCI := res.Transcript.TLS.Certificates[0]
			if len(leafCI.RawDER) == 0 || leafCI.IsSelfSigned {
				return
			}
			leafCert, perr := x509.ParseCertificate(leafCI.RawDER)
			if perr != nil {
				return
			}
			chain, warns := pki.FetchAIAChain(hctx, leafCert, pki.AIAChaseOptions{Timeout: f.timeout})
			res.Transcript.TLS.Errors = append(res.Transcript.TLS.Errors, warns...)
			if len(chain) == 0 {
				return
			}
			seen := make(map[string]bool, len(res.Transcript.TLS.Certificates))
			for _, c := range res.Transcript.TLS.Certificates {
				seen[c.SHA256] = true
			}
			for _, cert := range chain {
				sum := sha256.Sum256(cert.Raw)
				fp := hex.EncodeToString(sum[:])
				if seen[fp] {
					continue
				}
				seen[fp] = true
				spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
				res.Transcript.TLS.Certificates = append(res.Transcript.TLS.Certificates, model.CertInfo{
					Index:              len(res.Transcript.TLS.Certificates),
					SHA256:             fp,
					SPKISHA256:         hex.EncodeToString(spkiSum[:]),
					Subject:            cert.Subject.String(),
					Issuer:             cert.Issuer.String(),
					SerialNumber:       cert.SerialNumber.Text(16),
					NotBefore:          cert.NotBefore,
					NotAfter:           cert.NotAfter,
					ValidityDays:       cert.NotAfter.Sub(cert.NotBefore).Hours() / 24.0,
					KeyAlgorithm:       cert.PublicKeyAlgorithm.String(),
					SignatureAlgorithm: cert.SignatureAlgorithm.String(),
					IsCA:               cert.IsCA,
					RawDER:             cert.Raw,
				})
			}
		})
	}

	scanner, err := engine.NewScanner(engine.Config{
		Timeout:        f.timeout,
		Gentle:         f.gentle,
		Concurrency:    f.concurrency,
		Offline:        f.offline,
		ProxyURL:       f.proxyURL,
		Policies:       f.policies,
		VulnCorrelator: correlator,
		VRPTable:       vrpTable,
		SSLBL:          sslblStore,
		PostHooks:      postHooks,
	})
	if err != nil {
		return newCLIError(exitRuntimeError, err)
	}
	defer scanner.Close()

	var results []model.ScanResult
	for res := range scanner.ScanAll(ctx, targets) {
		results = append(results, res)
	}

	outW, closeOut, err := openOutputWriter(f.outputPath, streams.out)
	if err != nil {
		return newCLIError(exitRuntimeError, err)
	}
	defer closeOut()

	if err := writeScanResults(f.format, tlpVal, results, outW, streams.err); err != nil {
		return newCLIError(exitRuntimeError, err)
	}

	hasKEV, maxSevRank := evaluateExitThresholds(results)
	if f.failOnKEV && hasKEV {
		return newCLIError(exitRuntimeError, errors.New("active CISA KEV vulnerability detected (--fail-on-kev)"))
	}
	if failSevRank >= 0 && maxSevRank >= failSevRank {
		return newCLIError(exitPolicyFailure, fmt.Errorf("policy findings met or exceeded severity threshold %s", f.failOnSeverity))
	}
	return nil
}

func isValidScanFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "table", "json", "ndjson", "cbom", "cbom17", "sarif", "openvex":
		return true
	default:
		return false
	}
}

func parseTLP(raw string) (cdx.TLPClassification, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CLEAR":
		return cdx.TLPClassificationClear, nil
	case "GREEN":
		return cdx.TLPClassificationGreen, nil
	case "AMBER":
		return cdx.TLPClassificationAmber, nil
	case "RED":
		return cdx.TLPClassificationRed, nil
	default:
		return "", fmt.Errorf("invalid --tlp %q (expected CLEAR|GREEN|AMBER|RED)", raw)
	}
}

func parseSeverityThreshold(raw string) (int, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "INFO":
		return model.SeverityRank(model.SeverityInfo), true
	case "LOW":
		return model.SeverityRank(model.SeverityLow), true
	case "MEDIUM":
		return model.SeverityRank(model.SeverityMedium), true
	case "HIGH":
		return model.SeverityRank(model.SeverityHigh), true
	case "CRITICAL":
		return model.SeverityRank(model.SeverityCritical), true
	default:
		return -1, false
	}
}

func openOutputWriter(path string, fallback io.Writer) (io.Writer, func(), error) {
	if path == "" {
		return fallback, func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, func() {}, err
	}
	return f, func() { _ = f.Close() }, nil
}

func writeScanResults(format string, tlp cdx.TLPClassification, results []model.ScanResult, outW, errW io.Writer) error {
	hasIPInfo, hasEPSS := detectAttributions(results)
	fmtLower := strings.ToLower(strings.TrimSpace(format))

	switch fmtLower {
	case "json":
		enc := json.NewEncoder(outW)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			return err
		}
	case "ndjson":
		nw := model.NewNDJSONWriter(outW)
		for _, r := range results {
			if err := nw.Write(r); err != nil {
				return err
			}
		}
	case "cbom":
		if err := model.WriteCycloneDX(outW, Version, results...); err != nil {
			return err
		}
	case "cbom17":
		if err := governance.WriteCycloneDX17(outW, governance.CBOMOptions{
			SpecVersion: "1.7",
			ToolVersion: Version,
			TLP:         tlp,
		}, results...); err != nil {
			return err
		}
	case "sarif":
		if err := model.WriteSARIF(outW, Version, results...); err != nil {
			return err
		}
	case "openvex":
		if err := model.WriteOpenVEX(outW, results...); err != nil {
			return err
		}
	default: // table
		if err := writeScanTable(outW, results); err != nil {
			return err
		}
		if hasIPInfo {
			fmt.Fprintln(outW, model.IPInfoAttribution)
		}
		if hasEPSS {
			fmt.Fprintln(outW, vulnengine.FIRSTEPSSAttribution)
		}
		return nil
	}

	// Keep structured stdout pure JSON/NDJSON while emitting required attributions to stderr.
	if hasIPInfo {
		fmt.Fprintln(errW, model.IPInfoAttribution)
	}
	if hasEPSS {
		fmt.Fprintln(errW, vulnengine.FIRSTEPSSAttribution)
	}
	return nil
}

func writeScanTable(w io.Writer, results []model.ScanResult) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tPROTO\tSERVICE\tNEGOTIATED\tPOLICIES\tFINDINGS\tVULNS\tMAX_SEV")
	for _, r := range results {
		lbl := r.Target.FQDN
		if lbl == "" {
			lbl = r.Target.IP
		}
		lbl = fmt.Sprintf("%s:%d", lbl, r.Target.Port)
		svc := "-"
		if r.Service != nil {
			svc = string(r.Service.Role)
			if r.Service.Product != "" {
				svc = fmt.Sprintf("%s (%s)", r.Service.Role, r.Service.Product)
			}
		}
		neg := "-"
		if t := r.Transcript.TLS; t != nil {
			neg = strings.TrimSpace(t.NegotiatedVersion + " " + t.NegotiatedGroup)
		} else if s := r.Transcript.SSH; s != nil {
			neg = s.Banner
		} else if q := r.Transcript.QUIC; q != nil {
			neg = strings.TrimSpace(q.Version + " " + q.NegotiatedGroup)
		}
		if neg == "" {
			neg = "-"
		}
		pols := "-"
		if len(r.EvaluatedPolicies) > 0 {
			pols = strings.Join(r.EvaluatedPolicies, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
			lbl, r.Target.Transport, svc, neg, pols, len(r.Findings), len(r.Vulnerabilities), r.Summary.MaxSeverity)
	}
	return tw.Flush()
}

func detectAttributions(results []model.ScanResult) (hasIPInfo bool, hasEPSS bool) {
	for _, r := range results {
		if r.Network.IPInfoLoaded {
			hasIPInfo = true
		}
		for _, v := range r.Vulnerabilities {
			if v.EPSS != nil {
				hasEPSS = true
				break
			}
		}
	}
	return hasIPInfo, hasEPSS
}

func evaluateExitThresholds(results []model.ScanResult) (hasKEV bool, maxSevRank int) {
	for _, r := range results {
		for _, f := range r.Findings {
			if rank := model.SeverityRank(f.Severity); rank > maxSevRank {
				maxSevRank = rank
			}
		}
		for _, v := range r.Vulnerabilities {
			if v.KEV != nil && !v.Suppressed {
				hasKEV = true
			}
		}
	}
	return hasKEV, maxSevRank
}

func newCTCmd(streams ioStreams) *cobra.Command {
	var (
		domain         string
		source         string
		expectedIssuer string
		baseURL        string
		baselineDB     string
		token          string
		doScan         bool
		format         string
		timeout        time.Duration
		offline        bool
		outputPath     string
	)
	cmd := &cobra.Command{
		Use:   "ct",
		Short: "Discover subdomains via Certificate Transparency logs and optionally scan them",
		RunE: func(cmd *cobra.Command, args []string) error {
			if domain == "" && len(args) > 0 {
				domain = args[0]
			}
			if strings.TrimSpace(domain) == "" {
				return newCLIError(exitConfigError, errors.New("--domain is required"))
			}
			if !isValidScanFormat(format) {
				return newCLIError(exitConfigError, fmt.Errorf("invalid --format %q", format))
			}

			client := &http.Client{Timeout: timeout}
			disc := intel.NewCTDiscoverer(client)
			opts := intel.CTReviewOptions{
				Domain:           domain,
				CertSpotterToken: token,
				BaselineDBPath:   baselineDB,
			}
			if expectedIssuer != "" {
				opts.ExpectedIssuerSPKIs = []string{expectedIssuer}
			}
			if strings.EqualFold(source, "crtsh") {
				opts.CRTShDSN = baseURL
			} else if baseURL != "" {
				opts.CertSpotterBaseURL = baseURL
			}

			domains, err := disc.Discover(cmd.Context(), opts)
			if err != nil {
				return newCLIError(exitRuntimeError, err)
			}

			outW, closeOut, err := openOutputWriter(outputPath, streams.out)
			if err != nil {
				return newCLIError(exitRuntimeError, err)
			}
			defer closeOut()

			if !doScan {
				if strings.EqualFold(format, "json") {
					enc := json.NewEncoder(outW)
					enc.SetIndent("", "  ")
					return enc.Encode(domains)
				}
				tw := tabwriter.NewWriter(outW, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "FQDN\tSOURCE\tISSUER_CN\tALERTS")
				for _, d := range domains {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.FQDN, d.Source, d.IssuerCN, strings.Join(d.Alerts, ","))
				}
				return tw.Flush()
			}

			sc, err := engine.NewScanner(engine.Config{
				Timeout:  timeout,
				Offline:  offline,
				Policies: policy.DefaultPolicies,
			})
			if err != nil {
				return newCLIError(exitRuntimeError, err)
			}
			defer sc.Close()

			var results []model.ScanResult
			for res := range sc.ScanFromCT(cmd.Context(), domains, nil) {
				results = append(results, res)
			}
			if err := writeScanResults(format, "", results, outW, streams.err); err != nil {
				return newCLIError(exitRuntimeError, err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&domain, "domain", "", "Root domain to discover in CT logs")
	cmd.Flags().StringVar(&source, "source", "certspotter", "CT source: certspotter|crtsh")
	cmd.Flags().StringVar(&expectedIssuer, "expected-issuer", "", "Expected issuer SPKI SHA-256 hex for shadow-CA alerts")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "Optional Cert Spotter URL or crt.sh PostgreSQL DSN override")
	cmd.Flags().StringVar(&baselineDB, "baseline-db", "", "Optional bbolt CT baseline DB path")
	cmd.Flags().StringVar(&token, "certspotter-token", "", "Optional Cert Spotter bearer token")
	cmd.Flags().BoolVar(&doScan, "scan", false, "Scan discovered CT SANs on TLS port 443")
	cmd.Flags().StringVar(&format, "format", "table", "Output format")
	cmd.Flags().DurationVar(&timeout, "timeout", 15*time.Second, "Network timeout")
	cmd.Flags().BoolVar(&offline, "offline", false, "Disable live DNS fallback when --scan is enabled")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Write output to file instead of stdout")
	return cmd
}

func newDiffCmd(streams ioStreams) *cobra.Command {
	var (
		baselinePath string
		currentPath  string
		shelfLife    float64
		format       string
		outputPath   string
	)
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Diff two CycloneDX CBOM files for cryptographic drift and Mosca HNDL risk",
		RunE: func(_ *cobra.Command, _ []string) error {
			if baselinePath == "" || currentPath == "" {
				return newCLIError(exitConfigError, errors.New("--baseline and --current are required"))
			}
			baseRaw, err := os.ReadFile(baselinePath)
			if err != nil {
				return newCLIError(exitRuntimeError, fmt.Errorf("read baseline %s: %w", baselinePath, err))
			}
			curRaw, err := os.ReadFile(currentPath)
			if err != nil {
				return newCLIError(exitRuntimeError, fmt.Errorf("read current %s: %w", currentPath, err))
			}
			rep, err := governance.DiffCBOMs(baseRaw, curRaw, shelfLife)
			if err != nil {
				return newCLIError(exitConfigError, err)
			}

			outW, closeOut, err := openOutputWriter(outputPath, streams.out)
			if err != nil {
				return newCLIError(exitRuntimeError, err)
			}
			defer closeOut()

			if strings.EqualFold(format, "table") {
				fmt.Fprintf(outW, "Baseline: %s\nCurrent:  %s\nHNDL Score: %d (MoscaAtRisk=%v, ShelfLife=%.1fy)\nRegressions: %d\n",
					rep.BaselineSerial, rep.CurrentSerial, rep.HNDLPriorityScore, rep.MoscaAtRisk, rep.ShelfLifeYears, len(rep.Regressions))
				for _, r := range rep.Regressions {
					fmt.Fprintf(outW, "  [%s] %s (%s): %s\n", r.Severity, r.Code, r.Component, r.Description)
				}
				return nil
			}
			enc := json.NewEncoder(outW)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		},
	}
	cmd.Flags().StringVar(&baselinePath, "baseline", "", "Baseline CycloneDX CBOM JSON path")
	cmd.Flags().StringVar(&currentPath, "current", "", "Current CycloneDX CBOM JSON path")
	cmd.Flags().Float64Var(&shelfLife, "shelf-life", 5.0, "Data shelf-life horizon in years for Mosca HNDL scoring")
	cmd.Flags().StringVar(&format, "format", "json", "Output format: json|table")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Write output to file instead of stdout")
	return cmd
}

func newMCPCmd(_ ioStreams) *cobra.Command {
	var (
		stdio        bool
		qdbPath      string
		allowPrivate bool
		policies     []string
	)
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Run the qaudit MCP (Model Context Protocol) server",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !stdio {
				return newCLIError(exitConfigError, errors.New("specify --stdio to launch MCP stdio server"))
			}
			var matcher *vulnengine.Matcher
			if qdbPath != "" {
				m, err := vulnengine.OpenQDBFile(qdbPath)
				if err != nil {
					return newCLIError(exitRuntimeError, err)
				}
				matcher = m
			}
			srv := mcp.NewServer(mcp.Config{
				Version:         Version,
				Scope:           &mcp.ScopePolicy{AllowPrivate: allowPrivate},
				VulnMatcher:     matcher,
				DefaultPolicies: policies,
			})
			if err := srv.ServeStdio(cmd.Context(), nil, nil, os.Stderr); err != nil {
				return newCLIError(exitRuntimeError, err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&stdio, "stdio", false, "Serve MCP JSON-RPC over stdin/stdout (logs strictly to stderr)")
	cmd.Flags().StringVar(&qdbPath, "qdb", "", "Optional path to vulndb.qdb")
	cmd.Flags().BoolVar(&allowPrivate, "allow-private", false, "Allow private/RFC1918 targets in MCP scope policy")
	cmd.Flags().StringSliceVar(&policies, "policy", nil, "Default compliance policies")
	return cmd
}

func newDBCmd(streams ioStreams) *cobra.Command {
	dbCmd := &cobra.Command{
		Use:   "db",
		Short: "Manage offline vulnerability, truststore, and RPKI VRP databases",
	}

	var (
		vulns     bool
		trust     bool
		vrp       bool
		sslbl     bool
		offline   bool
		dataDir   string
		kevURL    string
		epssURL   string
		vrpURL    string
		sslblURL  string
		ccadbURL  string
		oneCRLURL string
		crlSetURL string
	)
	updateCmd := &cobra.Command{
		Use:   "update",
		Short: "Download or verify offline vulnerability (KEV/EPSS), WebPKI truststore, RPKI VRP, and abuse.ch SSLBL datasets",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !vulns && !trust && !vrp && !sslbl {
				vulns, trust, vrp = true, true, true
			}
			if dataDir == "" {
				cacheDir, err := os.UserCacheDir()
				if err != nil || cacheDir == "" {
					cacheDir = "."
				}
				dataDir = filepath.Join(cacheDir, "qaudit")
			}
			if err := os.MkdirAll(dataDir, 0o755); err != nil {
				return newCLIError(exitRuntimeError, err)
			}

			report := map[string]any{"data_dir": dataDir, "offline": offline}
			client := &http.Client{Timeout: 60 * time.Second}

			if vulns {
				qdbPath := filepath.Join(dataDir, "vulndb.qdb")
				if offline {
					if m, err := vulnengine.OpenQDBFile(qdbPath); err == nil {
						report["vulns"] = map[string]any{"status": "verified_offline", "path": qdbPath, "header": m.DBMetadata()}
					} else {
						report["vulns"] = map[string]any{"status": "not_present_offline", "path": qdbPath, "error": err.Error()}
					}
				} else {
					kevFeed, err := compiler.FetchKEVFeed(cmd.Context(), client, kevURL)
					if err != nil {
						return newCLIError(exitRuntimeError, fmt.Errorf("fetch KEV: %w", err))
					}
					epssDS, err := compiler.FetchEPSSGzip(cmd.Context(), client, epssURL)
					if err != nil {
						return newCLIError(exitRuntimeError, fmt.Errorf("fetch EPSS: %w", err))
					}
					rules := buildRulesFromKEVAndEPSS(kevFeed, epssDS)
					raw, err := compiler.CompileQDB(time.Now().UTC(), kevFeed.CatalogVersion, epssDS.ModelVersion, epssDS.ScoreDate, rules)
					if err != nil {
						return newCLIError(exitRuntimeError, fmt.Errorf("compile QDB: %w", err))
					}
					if err := intel.AtomicWriteFile(qdbPath, bytes.NewReader(raw), func(tmp string) error {
						_, oerr := vulnengine.OpenQDBFile(tmp)
						return oerr
					}); err != nil {
						return newCLIError(exitRuntimeError, err)
					}
					report["vulns"] = map[string]any{"status": "updated", "path": qdbPath, "kev_count": len(kevFeed.Vulnerabilities), "epss_count": len(epssDS.Scores)}
				}
			}

			if trust {
				ts := truststore.NewTrustStore()
				trustStatus := map[string]any{"status": "offline_baseline_ready"}
				if !offline {
					if ccadbURL != "" {
						dst := filepath.Join(dataDir, "ccadb.csv")
						if err := intel.DownloadAtomic(cmd.Context(), client, ccadbURL, dst, func(tmp string) error {
							f, err := os.Open(tmp)
							if err != nil {
								return err
							}
							defer f.Close()
							_, err = ts.LoadCCADBCSV(f)
							return err
						}); err != nil {
							return newCLIError(exitRuntimeError, err)
						}
					}
					if oneCRLURL != "" {
						dst := filepath.Join(dataDir, "onecrl.json")
						if err := intel.DownloadAtomic(cmd.Context(), client, oneCRLURL, dst, func(tmp string) error {
							f, err := os.Open(tmp)
							if err != nil {
								return err
							}
							defer f.Close()
							return ts.LoadOneCRLJSON(f)
						}); err != nil {
							return newCLIError(exitRuntimeError, err)
						}
					}
					if crlSetURL != "" {
						dst := filepath.Join(dataDir, "crlset.json")
						if err := intel.DownloadAtomic(cmd.Context(), client, crlSetURL, dst, func(tmp string) error {
							f, err := os.Open(tmp)
							if err != nil {
								return err
							}
							defer f.Close()
							return ts.LoadCRLSetJSON(f)
						}); err != nil {
							return newCLIError(exitRuntimeError, err)
						}
					}
					trustStatus["status"] = "updated"
				}
				report["trust"] = trustStatus
			}

			if vrp {
				vrpPath := filepath.Join(dataDir, "rpki.json")
				if offline {
					if vt, err := intel.LoadVRPFile(vrpPath); err == nil {
						report["vrp"] = map[string]any{"status": "verified_offline", "path": vrpPath, "count": vt.Count()}
					} else {
						report["vrp"] = map[string]any{"status": "not_present_offline", "path": vrpPath, "error": err.Error()}
					}
				} else if vrpURL == "" {
					report["vrp"] = map[string]any{"status": "skipped_no_vrp_url", "path": vrpPath}
				} else {
					if err := intel.DownloadAtomic(cmd.Context(), client, vrpURL, vrpPath, func(tmp string) error {
						_, err := intel.LoadVRPFile(tmp)
						return err
					}); err != nil {
						return newCLIError(exitRuntimeError, err)
					}
					vt, _ := intel.LoadVRPFile(vrpPath)
					report["vrp"] = map[string]any{"status": "updated", "path": vrpPath, "count": vt.Count()}
				}
			}

			if sslbl {
				sslblPath := filepath.Join(dataDir, "sslblacklist.csv")
				if offline {
					if st, err := intel.LoadSSLBLFile(sslblPath); err == nil {
						report["sslbl"] = map[string]any{"status": "verified_offline", "path": sslblPath, "count": st.Count()}
					} else {
						report["sslbl"] = map[string]any{"status": "not_present_offline", "path": sslblPath, "error": err.Error()}
					}
				} else {
					if err := intel.DownloadAtomic(cmd.Context(), client, sslblURL, sslblPath, func(tmp string) error {
						_, err := intel.LoadSSLBLFile(tmp)
						return err
					}); err != nil {
						return newCLIError(exitRuntimeError, err)
					}
					st, _ := intel.LoadSSLBLFile(sslblPath)
					report["sslbl"] = map[string]any{"status": "updated", "path": sslblPath, "count": st.Count()}
				}
			}

			enc := json.NewEncoder(streams.out)
			enc.SetIndent("", "  ")
			return enc.Encode(report)
		},
	}
	updateCmd.Flags().BoolVar(&vulns, "vulns", false, "Update CISA KEV + FIRST EPSS vulndb.qdb")
	updateCmd.Flags().BoolVar(&trust, "trust", false, "Update CCADB / OneCRL / CRLSet truststore artifacts")
	updateCmd.Flags().BoolVar(&vrp, "vrp", false, "Update RPKI Validated ROA Payload (rpki.json)")
	updateCmd.Flags().BoolVar(&sslbl, "sslbl", false, "Update abuse.ch SSLBL malicious TLS certificate CSV (sslblacklist.csv)")
	updateCmd.Flags().BoolVar(&offline, "offline", false, "Verify local database artifacts without network I/O")
	updateCmd.Flags().StringVar(&dataDir, "data-dir", "", "Directory to store/verify local databases")
	updateCmd.Flags().StringVar(&kevURL, "kev-url", compiler.CISAKEVFeedURL, "CISA KEV JSON feed URL")
	updateCmd.Flags().StringVar(&epssURL, "epss-url", compiler.EmpiricalSecurityEPSSURL, "FIRST/Empirical Security EPSS CSV.gz URL")
	updateCmd.Flags().StringVar(&vrpURL, "vrp-url", "", "RPKI VRP rpki.json URL (e.g., https://rpki.cloudflare.com/rpki.json)")
	updateCmd.Flags().StringVar(&sslblURL, "sslbl-url", intel.DefaultSSLBLURL, "abuse.ch SSLBL CSV URL")
	updateCmd.Flags().StringVar(&ccadbURL, "ccadb-url", "", "CCADB v5 CSV URL")
	updateCmd.Flags().StringVar(&oneCRLURL, "onecrl-url", "", "Mozilla OneCRL JSON URL")
	updateCmd.Flags().StringVar(&crlSetURL, "crlset-url", "", "Chrome CRLSet JSON URL")

	dbCmd.AddCommand(updateCmd)
	return dbCmd
}

func buildRulesFromKEVAndEPSS(kevFeed *compiler.KEVFeed, epssDS *compiler.EPSSDataset) []compiler.BuildInputRule {
	var rules []compiler.BuildInputRule
	if kevFeed == nil {
		return rules
	}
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
	return rules
}

func newPreflightCmd(streams ioStreams) *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Check kernel capabilities, ulimits, MPTCP sysctls, and high-speed scan readiness",
		RunE: func(_ *cobra.Command, _ []string) error {
			rep := preflight.Check()
			if strings.EqualFold(format, "json") {
				enc := json.NewEncoder(streams.out)
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}
			if !strings.EqualFold(format, "text") {
				return newCLIError(exitConfigError, fmt.Errorf("invalid --format %q (expected text|json)", format))
			}
			fmt.Fprintf(streams.out, "OS:                %s\n", rep.OS)
			if rep.KernelVersion != "" {
				fmt.Fprintf(streams.out, "Kernel:            %s\n", rep.KernelVersion)
			}
			fmt.Fprintf(streams.out, "io_uring:          %v\n", rep.IOUringSupported)
			fmt.Fprintf(streams.out, "CAP_NET_RAW:       %v\n", rep.CapNetRaw)
			fmt.Fprintf(streams.out, "RLIMIT_NOFILE:     %d (ok=%v)\n", rep.RLimitNoFile, rep.RLimitNoFileOK)
			fmt.Fprintf(streams.out, "MPTCP enabled:     %v (patched=%v)\n", rep.MPTCPEnabled, rep.KernelMPTCPPAtched)
			for _, w := range rep.Warnings {
				fmt.Fprintf(streams.out, "WARN: %s\n", w)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text|json")
	return cmd
}

func newVersionCmd(streams ioStreams) *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print qaudit version, FIPS 140-3 enforcement status, and Go runtime version",
		RunE: func(_ *cobra.Command, _ []string) error {
			info := struct {
				Version      string `json:"version"`
				FIPSEnforced bool   `json:"fips_enforced"`
				GoVersion    string `json:"go_version"`
				OS           string `json:"os"`
				Arch         string `json:"arch"`
			}{
				Version:      Version,
				FIPSEnforced: fips140.Enforced(),
				GoVersion:    runtime.Version(),
				OS:           runtime.GOOS,
				Arch:         runtime.GOARCH,
			}
			if jsonOut {
				enc := json.NewEncoder(streams.out)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}
			fmt.Fprintf(streams.out, "qaudit %s (go=%s os=%s/%s fips_enforced=%v)\n",
				info.Version, info.GoVersion, info.OS, info.Arch, info.FIPSEnforced)
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output version metadata as JSON")
	return cmd
}

type uiFlags struct {
	listenAddr string
	dbPath     string
	qdbPath    string
	vrpPath    string
	sslblPath  string
	policies   []string
	timeout    time.Duration
	gentle     bool
	offline    bool
	noOpen     bool
}

func defaultUIFlags() uiFlags {
	return uiFlags{
		listenAddr: "127.0.0.1:8080",
		policies:   []string{"cabf-2026", "chrome-164", "nist-ir-8547"},
		timeout:    3 * time.Second,
	}
}

func newUICmd(streams ioStreams) *cobra.Command {
	f := defaultUIFlags()
	cmd := &cobra.Command{
		Use:     "ui",
		Aliases: []string{"interface"},
		Short:   "Launch the self-hosted web interface and local API",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return execUI(cmd.Context(), f, streams)
		},
	}
	cmd.Flags().StringVar(&f.listenAddr, "listen", f.listenAddr, "Local HTTP bind address for the UI and API")
	cmd.Flags().StringVar(&f.dbPath, "db", "", "Path to bbolt scan history database (defaults to user cache dir; use 'memory' for ephemeral)")
	cmd.Flags().StringVar(&f.qdbPath, "qdb", "", "Optional path to compiled vulndb.qdb")
	cmd.Flags().StringVar(&f.vrpPath, "vrp", "", "Optional path to RPKI VRP rpki.json")
	cmd.Flags().StringVar(&f.sslblPath, "sslbl", "", "Optional path to offline abuse.ch SSLBL sslblacklist.csv")
	cmd.Flags().StringSliceVar(&f.policies, "policy", f.policies, "Compliance policy profiles to evaluate")
	cmd.Flags().DurationVar(&f.timeout, "timeout", f.timeout, "Per-probe network timeout")
	cmd.Flags().BoolVar(&f.gentle, "gentle", false, "Throttle per-IP concurrency to GentleMaxConnsPerIP (2)")
	cmd.Flags().BoolVar(&f.offline, "offline", false, "Disable live DNS and fallback enrichment queries")
	cmd.Flags().BoolVar(&f.noOpen, "no-open", false, "Do not automatically open the web interface in a browser")
	return cmd
}

func execUI(ctx context.Context, f uiFlags, streams ioStreams) error {
	var store *api.Store
	if !strings.EqualFold(strings.TrimSpace(f.dbPath), "memory") {
		dbPath := strings.TrimSpace(f.dbPath)
		if dbPath == "" {
			if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
				qDir := filepath.Join(cacheDir, "qaudit")
				if err := os.MkdirAll(qDir, 0o755); err == nil {
					dbPath = filepath.Join(qDir, "ui-scans.db")
				}
			}
		}
		if dbPath != "" {
			st, err := api.OpenStore(dbPath)
			if err != nil {
				return newCLIError(exitRuntimeError, fmt.Errorf("open scan store %s: %w", dbPath, err))
			}
			defer st.Close()
			store = st
		}
	}

	var correlator engine.VulnCorrelator
	if f.qdbPath != "" {
		m, err := vulnengine.OpenQDBFile(f.qdbPath)
		if err != nil {
			return newCLIError(exitRuntimeError, fmt.Errorf("open qdb %s: %w", f.qdbPath, err))
		}
		correlator = m
	}

	var vrpTable *intel.VRPTable
	if f.vrpPath != "" {
		vt, err := intel.LoadVRPFile(f.vrpPath)
		if err != nil {
			return newCLIError(exitRuntimeError, fmt.Errorf("load vrp %s: %w", f.vrpPath, err))
		}
		vrpTable = vt
	}

	var sslblStore *intel.SSLBLStore
	if f.sslblPath != "" {
		st, err := intel.LoadSSLBLFile(f.sslblPath)
		if err != nil {
			return newCLIError(exitRuntimeError, fmt.Errorf("load sslbl %s: %w", f.sslblPath, err))
		}
		sslblStore = st
	}

	scanner, err := engine.NewScanner(engine.Config{
		Timeout:        f.timeout,
		Gentle:         f.gentle,
		Offline:        f.offline,
		Policies:       f.policies,
		VulnCorrelator: correlator,
		VRPTable:       vrpTable,
		SSLBL:          sslblStore,
	})
	if err != nil {
		return newCLIError(exitRuntimeError, err)
	}
	defer scanner.Close()

	apiSrv := api.NewServer(Version, scanner, store)
	apiSrv.Correlator = correlator
	defer apiSrv.Close()

	lc := transport.NewHardenedListenConfig()
	ln, err := lc.Listen(ctx, "tcp", f.listenAddr)
	if err != nil {
		return newCLIError(exitRuntimeError, fmt.Errorf("listen %s: %w", f.listenAddr, err))
	}
	defer ln.Close()

	urlStr := browserURLForAddr(ln.Addr().String())
	fmt.Fprintf(streams.out, "qaudit interface listening at %s (press Ctrl+C to stop)\n", urlStr)

	if !f.noOpen {
		go openBrowserURL(urlStr)
	}

	srv := &http.Server{
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		apiSrv.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return newCLIError(exitRuntimeError, err)
	}
	return nil
}

func browserURLForAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" {
			return "http://" + net.JoinHostPort("127.0.0.1", port)
		}
	}
	return "http://" + addr
}

func openBrowserURL(targetURL string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	_ = cmd.Start()
}
