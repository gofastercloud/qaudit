package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/vuln/compiler"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
)

func startMockTLSServerForCLI(t *testing.T) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "cli-mock.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				fips140.WithoutEnforcement(func() {
					_ = conn.(*tls.Conn).Handshake()
				})
			}(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func startMockSSHServerForCLI(t *testing.T) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.6p1\r\n")
				var payload []byte
				payload = append(payload, 20)
				payload = append(payload, make([]byte, 16)...)
				wl := func(s string) {
					payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
					payload = append(payload, s...)
				}
				wl("curve25519-sha256,kex-strict-s-v00@openssh.com")
				wl("ssh-ed25519")
				wl("chacha20-poly1305@openssh.com")
				wl("chacha20-poly1305@openssh.com")
				wl("hmac-sha2-256-etm@openssh.com")
				wl("hmac-sha2-256-etm@openssh.com")
				wl("none")
				wl("none")
				wl("")
				wl("")
				payload = append(payload, 0, 0, 0, 0, 0)
				pad := 6
				pkt := make([]byte, 0, 5+len(payload)+pad)
				pkt = binary.BigEndian.AppendUint32(pkt, uint32(1+len(payload)+pad))
				pkt = append(pkt, byte(pad))
				pkt = append(pkt, payload...)
				pkt = append(pkt, make([]byte, pad)...)
				_, _ = conn.Write(pkt)
			}(c)
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func runTestCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runCLI(context.Background(), args, ioStreams{
		in:  strings.NewReader(""),
		out: &stdout,
		err: &stderr,
	})
	return code, stdout.String(), stderr.String()
}

func TestVersionAndPreflightCommands(t *testing.T) {
	code, out, errOut := runTestCLI("version")
	if code != exitOK {
		t.Fatalf("version failed code=%d err=%s", code, errOut)
	}
	if !strings.Contains(out, Version) || !strings.Contains(out, runtime.Version()) || !strings.Contains(out, "fips_enforced=") {
		t.Fatalf("unexpected version output: %q", out)
	}

	code, out, errOut = runTestCLI("version", "--json")
	if code != exitOK {
		t.Fatalf("version --json failed code=%d err=%s", code, errOut)
	}
	var verObj map[string]any
	if err := json.Unmarshal([]byte(out), &verObj); err != nil || verObj["go_version"] != runtime.Version() {
		t.Fatalf("unexpected version JSON: %q err=%v", out, err)
	}

	code, out, errOut = runTestCLI("preflight", "--format", "json")
	if code != exitOK {
		t.Fatalf("preflight --format json failed code=%d err=%s", code, errOut)
	}
	var pf map[string]any
	if err := json.Unmarshal([]byte(out), &pf); err != nil || pf["os"] == "" {
		t.Fatalf("unexpected preflight JSON: %q err=%v", out, err)
	}

	code, out, _ = runTestCLI("preflight")
	if code != exitOK || !strings.Contains(out, "RLIMIT_NOFILE:") {
		t.Fatalf("unexpected preflight text output: code=%d out=%q", code, out)
	}
}

func TestDiffCommand(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.cdx.json")
	curPath := filepath.Join(dir, "current.cdx.json")

	baseRes := model.ScanResult{
		ScanID: "s1",
		Target: model.Target{IP: "198.51.100.1", Port: 443, Transport: model.TransportTLS},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:  "TLS 1.3",
				NegotiatedGroup:    "X25519MLKEM768",
				PQCSupportedGroups: []string{"X25519MLKEM768"},
			},
		},
	}
	curRes := model.ScanResult{
		ScanID: "s2",
		Target: model.Target{IP: "198.51.100.1", Port: 443, Transport: model.TransportTLS},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion: "TLS 1.3",
				NegotiatedGroup:   "x25519",
			},
		},
	}

	var baseBuf, curBuf bytes.Buffer
	if err := governance.WriteCycloneDX17(&baseBuf, governance.CBOMOptions{SpecVersion: "1.7"}, baseRes); err != nil {
		t.Fatal(err)
	}
	if err := governance.WriteCycloneDX17(&curBuf, governance.CBOMOptions{SpecVersion: "1.7"}, curRes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(basePath, baseBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(curPath, curBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runTestCLI("diff", "--baseline", basePath, "--current", curPath, "--shelf-life", "7")
	if code != exitOK {
		t.Fatalf("diff failed code=%d err=%s", code, errOut)
	}
	var rep governance.CBOMDiffReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid diff JSON: %v\n%s", err, out)
	}
	if rep.ShelfLifeYears != 7 || len(rep.Regressions) == 0 || rep.Regressions[0].Code != "DRIFT_PQC_REGRESSION" {
		t.Fatalf("unexpected diff report: %+v", rep)
	}
}

func TestScanFormatsAndExitCodesAgainstLocalMocks(t *testing.T) {
	tlsHost, tlsPort := startMockTLSServerForCLI(t)
	sshHost, sshPort := startMockSSHServerForCLI(t)

	// Build QDB with KEV + EPSS for OpenSSH_9.6p1
	qdbPath := filepath.Join(t.TempDir(), "vulndb.qdb")
	rawQDB, err := compiler.CompileQDB(time.Now().UTC(), "2026.12.09", "v2026.06.15", "2026-12-09", []compiler.BuildInputRule{
		{
			Ecosystem:  "openssh",
			Vendor:     "openbsd",
			Product:    "openssh",
			MinVersion: "8.5p1",
			MaxVersion: "9.8p1",
			Flags:      compiler.FlagMinInclusive | compiler.FlagIsKEV | compiler.FlagSSVCActive,
			CVEID:      "CVE-2024-6387",
			CVSSv3:     8.1,
			EPSSScore:  0.85,
			EPSSPct:    0.99,
			KEV: &model.KEVMetadata{
				CatalogVersion: "2026.12.09",
				DateAdded:      "2026-12-09",
				DueDate:        "2026-12-12",
				RequiredAction: "Upgrade OpenSSH",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(qdbPath, rawQDB, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Exit 0: clean scan without fail flags, format json
	code, out, errOut := runTestCLI("scan", "--offline", "--format", "json", "https://"+tlsHost+":"+tlsPort)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, errOut)
	}
	var results []model.ScanResult
	if err := json.Unmarshal([]byte(out), &results); err != nil || len(results) != 1 {
		t.Fatalf("expected 1 JSON scan result, err=%v out=%s", err, out)
	}

	// 2. Exit 0: table format + cbom17 + cbom-xml + sarif + openvex + ndjson
	for _, fmtName := range []string{"table", "ndjson", "cbom", "cbom17", "cbom-xml", "sarif", "openvex"} {
		c, o, e := runTestCLI("scan", "--offline", "--format", fmtName, "--tlp", "GREEN", "https://"+tlsHost+":"+tlsPort)
		if c != exitOK || strings.TrimSpace(o) == "" {
			t.Fatalf("format %s failed: code=%d out=%q err=%q", fmtName, c, o, e)
		}
		if fmtName == "cbom-xml" && !strings.Contains(o, "<bom ") {
			t.Fatalf("expected XML <bom> element for cbom-xml, got:\n%s", o)
		}
	}

	// 3. --targets-file (-f) reads newline-separated targets, skipping blank lines and # comments
	targetsPath := filepath.Join(t.TempDir(), "targets.txt")
	targetsBody := "# comment\n\nhttps://" + tlsHost + ":" + tlsPort + "\n"
	if err := os.WriteFile(targetsPath, []byte(targetsBody), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runTestCLI("scan", "--offline", "-f", targetsPath, "--format", "json")
	if code != exitOK {
		t.Fatalf("expected exit 0 on --targets-file, got %d (err=%s)", code, errOut)
	}
	var fileResults []model.ScanResult
	if err := json.Unmarshal([]byte(out), &fileResults); err != nil || len(fileResults) != 1 {
		t.Fatalf("expected 1 JSON scan result from --targets-file, err=%v out=%s", err, out)
	}

	// 4. Exit 3: --fail-on-kev triggers against mock SSH + compiled QDB, and prints EPSS attribution
	code, out, errOut = runTestCLI("scan", "--offline", "--qdb", qdbPath, "--fail-on-kev", "--format", "table", "ssh://"+sshHost+":"+sshPort)
	if code != exitRuntimeError {
		t.Fatalf("expected exit 3 on --fail-on-kev, got %d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, vulnengine.FIRSTEPSSAttribution) {
		t.Fatalf("expected FIRST EPSS attribution in table output, got %q", out)
	}

	// 5. Exit 2: config/usage errors
	badInvocations := [][]string{
		{"scan"},
		{"scan", "--format", "xml", "127.0.0.1"},
		{"scan", "--fail-on-severity", "BOGUS", "127.0.0.1"},
		{"scan", "--send-proxy-v2", "--send-proxy-v2-local", "127.0.0.1"},
		{"scan", "invalid/cidr/99"},
	}
	for _, inv := range badInvocations {
		c, _, _ := runTestCLI(inv...)
		if c != exitConfigError {
			t.Fatalf("expected exit 2 for %v, got %d", inv, c)
		}
	}

	// 6. Exit 3: runtime I/O error (missing qdb file)
	code, _, _ = runTestCLI("scan", "--offline", "--qdb", filepath.Join(t.TempDir(), "missing.qdb"), "https://"+tlsHost+":"+tlsPort)
	if code != exitRuntimeError {
		t.Fatalf("expected exit 3 for missing qdb, got %d", code)
	}
}

func TestAttributionHelpersAndOfflineDBUpdateAndCT(t *testing.T) {
	// Verify IPInfoAttribution + FIRSTEPSSAttribution emission
	var out, errBuf bytes.Buffer
	err := writeScanResults("table", "", []model.ScanResult{
		{
			Target:  model.Target{IP: "1.1.1.1", Port: 443, Transport: model.TransportTLS},
			Network: model.NetworkContext{IPInfoLoaded: true},
			Vulnerabilities: []model.VulnFinding{
				{CVEID: "CVE-2024-6387", EPSS: &model.EPSSMetadata{Score: 0.5, Percentile: 0.9}},
			},
		},
	}, &out, &errBuf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), model.IPInfoAttribution) || !strings.Contains(out.String(), vulnengine.FIRSTEPSSAttribution) {
		t.Fatalf("expected IPInfo + EPSS attributions in output: %s", out.String())
	}

	// db update --offline
	dataDir := t.TempDir()
	code, dbOut, dbErr := runTestCLI("db", "update", "--offline", "--data-dir", dataDir)
	if code != exitOK || !strings.Contains(dbOut, "offline_baseline_ready") {
		t.Fatalf("db update --offline failed: code=%d out=%s err=%s", code, dbOut, dbErr)
	}

	// Verify scrubCurrentEnv strips removed GODEBUG tokens
	t.Setenv("GODEBUG", "asynctimerchan=1,http2debug=1,tlsrsakex=1")
	scrubCurrentEnv()
	if got := os.Getenv("GODEBUG"); got != "http2debug=1" {
		t.Fatalf("expected scrubbed GODEBUG=http2debug=1, got %q", got)
	}
}

func TestUICommandLaunchesAndServes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	var errBuf bytes.Buffer

	done := make(chan int, 1)
	go func() {
		defer pw.Close()
		done <- runCLI(ctx, []string{"ui", "--listen", "127.0.0.1:0", "--db", "memory", "--offline", "--no-open"}, ioStreams{
			in:  strings.NewReader(""),
			out: pw,
			err: &errBuf,
		})
	}()

	lineBuf := make([]byte, 512)
	n, err := pr.Read(lineBuf)
	if err != nil {
		t.Fatalf("failed reading UI startup line: %v (stderr=%s)", err, errBuf.String())
	}
	line := string(lineBuf[:n])
	idx := strings.Index(line, "http://")
	if idx < 0 {
		t.Fatalf("expected listening URL in output, got %q", line)
	}
	rest := line[idx:]
	urlStr := strings.Fields(rest)[0]

	resp, err := http.Get(urlStr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", resp.StatusCode)
	}

	resp, err = http.Get(urlStr + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "qaudit") {
		t.Fatalf("expected 200 HTML UI on /, got status=%d", resp.StatusCode)
	}

	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("expected exit 0 on graceful UI shutdown, got %d (stderr=%s)", code, errBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for UI command shutdown")
	}
}

func TestUICommandRootFlagAndSSEShutdownPrompt(t *testing.T) {
	if got := browserURLForAddr("0.0.0.0:8080"); got != "http://127.0.0.1:8080" {
		t.Fatalf("browserURLForAddr(0.0.0.0:8080) = %q, want http://127.0.0.1:8080", got)
	}
	if got := browserURLForAddr("[::]:8080"); got != "http://127.0.0.1:8080" {
		t.Fatalf("browserURLForAddr([::]:8080) = %q, want http://127.0.0.1:8080", got)
	}

	// Verify `qaudit ui` shuts down promptly (<1s) even while an SSE client is connected.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	var errBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		defer pw.Close()
		done <- runCLI(ctx, []string{"ui", "--listen", "127.0.0.1:0", "--db", "memory", "--offline", "--no-open"}, ioStreams{
			in:  strings.NewReader(""),
			out: pw,
			err: &errBuf,
		})
	}()

	lineBuf := make([]byte, 512)
	n, err := pr.Read(lineBuf)
	if err != nil {
		t.Fatalf("failed reading UI startup line: %v (stderr=%s)", err, errBuf.String())
	}
	line := string(lineBuf[:n])
	idx := strings.Index(line, "http://")
	if idx < 0 {
		t.Fatalf("expected listening URL in output, got %q", line)
	}
	urlStr := strings.Fields(line[idx:])[0]

	sseReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, urlStr+"/api/v1/queue/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /api/v1/queue/events failed: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on SSE stream, got %d", sseResp.StatusCode)
	}

	start := time.Now()
	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Fatalf("expected exit 0 on SSE shutdown, got %d (stderr=%s)", code, errBuf.String())
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("UI shutdown with active SSE took %v, expected <1s", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UI shutdown with active SSE connection")
	}

	// Verify `qaudit --ui` root flag is registered and accepted cleanly.
	var rootOut, rootErr bytes.Buffer
	rootCmd := newRootCmd(ioStreams{in: strings.NewReader(""), out: &rootOut, err: &rootErr})
	rootCmd.SetOut(&rootOut)
	rootCmd.SetErr(&rootErr)
	rootCmd.SetArgs([]string{"--ui", "--help"})
	if err := rootCmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("qaudit --ui --help failed: %v", err)
	}
	if !strings.Contains(rootOut.String(), "--ui") {
		t.Fatalf("expected --ui flag in root help output, got %q", rootOut.String())
	}
}

func TestScanHelpAndDiscoverAutoPolicy(t *testing.T) {
	var out, errBuf bytes.Buffer
	rootCmd := newRootCmd(ioStreams{in: strings.NewReader(""), out: &out, err: &errBuf})
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errBuf)
	rootCmd.SetArgs([]string{"scan", "--help"})
	if err := rootCmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("qaudit scan --help failed: %v", err)
	}
	help := out.String()
	for _, needle := range []string{
		"--discover",
		"--discover-timeout",
		"--targets-file",
		"cbom-xml",
		"integrations/nmap/qaudit.nse",
		"WireGuard",
		"51820",
	} {
		if !strings.Contains(help, needle) {
			t.Fatalf("expected %q in scan --help output, got:\n%s", needle, help)
		}
	}

	scanCmd := newScanCmd(ioStreams{in: strings.NewReader(""), out: &out, err: &errBuf})
	if err := scanCmd.ParseFlags([]string{"--discover"}); err != nil {
		t.Fatalf("ParseFlags(--discover) failed: %v", err)
	}
	discVal, err := scanCmd.Flags().GetBool("discover")
	if err != nil || !discVal {
		t.Fatalf("expected --discover=true, got %v (err=%v)", discVal, err)
	}

	// Verify writeScanTable renders SERVICE column and omits POLICIES.
	var tbl bytes.Buffer
	err = writeScanTable(&tbl, []model.ScanResult{
		{
			Target: model.Target{FQDN: "vpn.example.test", Port: 443, Transport: model.TransportTLS},
			Service: &model.DetectedService{
				Role:    model.ServiceRoleVPNSSL,
				Product: "Cisco AnyConnect",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tblStr := tbl.String()
	for _, needle := range []string{"SERVICE", "vpn-ssl (Cisco AnyConnect)"} {
		if !strings.Contains(tblStr, needle) {
			t.Fatalf("expected %q in table output, got:\n%s", needle, tblStr)
		}
	}
	if strings.Contains(tblStr, "POLICIES") {
		t.Fatalf("unexpected POLICIES column in table output:\n%s", tblStr)
	}
}

func TestReadTargetsFileStdin(t *testing.T) {
	stdin := strings.NewReader("# header comment\n\n  example.com  \n192.0.2.10:8443\n")
	got, err := readTargetsFile("-", stdin)
	if err != nil {
		t.Fatalf("readTargetsFile(-) error = %v", err)
	}
	if len(got) != 2 || got[0] != "example.com" || got[1] != "192.0.2.10:8443" {
		t.Fatalf("readTargetsFile(-) = %v, want [example.com 192.0.2.10:8443]", got)
	}
}

func TestExpandDiscoverHostsCIDR(t *testing.T) {
	hosts := expandDiscoverHosts([]string{"172.28.0.0/28", "example.com"})
	// /28 has 16 addresses; skipping network (.0) and broadcast (.15) leaves 14 host IPs + example.com.
	if len(hosts) != 15 {
		t.Fatalf("expected 15 expanded hosts, got %d: %v", len(hosts), hosts)
	}
	if hosts[0] != "172.28.0.1" || hosts[13] != "172.28.0.14" || hosts[14] != "example.com" {
		t.Fatalf("unexpected expanded hosts: %v", hosts)
	}

	single := expandDiscoverHosts([]string{"192.0.2.10/32"})
	if len(single) != 1 || single[0] != "192.0.2.10" {
		t.Fatalf("expected [192.0.2.10], got %v", single)
	}
}

func TestWriteScanTableMultiProtocolNegotiated(t *testing.T) {
	var tbl bytes.Buffer
	err := writeScanTable(&tbl, []model.ScanResult{
		{
			Target: model.Target{IP: "127.0.0.1", Port: 443, Transport: model.TransportTLS},
			Transcript: model.ProtocolTranscript{TLS: &model.TLSTranscript{
				NegotiatedVersion:       "TLS 1.2",
				NegotiatedCipher:        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				MTLSClientCertRequested: true,
			}},
		},
		{
			Target: model.Target{IP: "127.0.0.1", Port: 587, Transport: model.TransportTLS},
			Transcript: model.ProtocolTranscript{TLS: &model.TLSTranscript{
				NegotiatedVersion: "TLS 1.3",
				NegotiatedGroup:   "X25519MLKEM768",
				StartTLSProtocol:  "smtp",
				StartTLSSucceeded: true,
			}},
		},
		{
			Target: model.Target{IP: "127.0.0.1", Port: 443, Transport: model.TransportQUIC},
			Transcript: model.ProtocolTranscript{QUIC: &model.QUICTranscript{
				Version:         "QUICv1",
				NegotiatedGroup: "X25519MLKEM768",
			}},
		},
		{
			Target: model.Target{IP: "127.0.0.1", Port: 443, Transport: model.TransportDTLS},
			Transcript: model.ProtocolTranscript{DTLS: &model.DTLSTranscript{
				NegotiatedVersion: "DTLS 1.2",
				NegotiatedCipher:  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				CookieExchange:    true,
			}},
		},
		{
			Target: model.Target{IP: "127.0.0.1", Port: 22, Transport: model.TransportSSH},
			Transcript: model.ProtocolTranscript{SSH: &model.SSHTranscript{
				Banner: "SSH-2.0-OpenSSH_9.9p1",
				PQCKex: []string{"mlkem768x25519-sha256"},
			}},
		},
		{
			Target: model.Target{IP: "127.0.0.1", Port: 500, Transport: model.TransportIKEv2},
			Transcript: model.ProtocolTranscript{IKEv2: &model.IKEv2Transcript{
				ClassicalAcceptedGroups: []string{"ECP-384"},
				ADDKEMLKEMSupported:     []string{"ML-KEM-1024"},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := tbl.String()
	for _, want := range []string{
		"TLS 1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 [mTLS]",
		"TLS 1.3 X25519MLKEM768 (STARTTLS:smtp)",
		"QUICv1 X25519MLKEM768",
		"DTLS 1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (cookie)",
		"SSH-2.0-OpenSSH_9.9p1 (mlkem768x25519-sha256)",
		"IKEv2 ECP-384 + ML-KEM-1024",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in table output, got:\n%s", want, out)
		}
	}
}
