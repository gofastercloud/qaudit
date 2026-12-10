package integrations_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/internal/api"
	"github.com/gofastercloud/qaudit/internal/forge/oracle"
	"github.com/gofastercloud/qaudit/internal/forge/personas"
	"github.com/gofastercloud/qaudit/internal/mcp"
	"github.com/gofastercloud/qaudit/internal/rpc"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
)

type wireOnlyCorrelator struct{}

func (wireOnlyCorrelator) CorrelateResult(_ netip.Addr, _ uint16, _ string, tx *model.ProtocolTranscript, _ *model.FingerprintResult) ([]model.VulnFinding, string, error) {
	return vulnengine.EvaluateWireConfirmedCVEs(tx), "", nil
}

type grpcJSONCodec struct{}

func (grpcJSONCodec) Marshal(v any) ([]byte, error)   { return json.Marshal(v) }
func (grpcJSONCodec) Unmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
func (grpcJSONCodec) Name() string                    { return "json" }

type integrationStack struct {
	repoRoot   string
	personas   map[string]personas.BoundPersona
	apiURL     string
	httpClient *http.Client
	sockPath   string
	grpcAddr   string
	goBin      string
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("failed to locate repository root containing go.mod")
		}
		dir = parent
	}
}

func resolveGoBinary(t *testing.T) string {
	t.Helper()
	candidate := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	pathBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go binary not found via GOROOT or PATH: %v", err)
	}
	return pathBin
}

func startIntegrationStack(t *testing.T) *integrationStack {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	core, err := personas.StartCorePersonas(ctx, "127.0.0.1", 2)
	if err != nil {
		t.Fatalf("StartCorePersonas failed: %v", err)
	}
	t.Cleanup(core.Close)

	delta, err := personas.StartDeltaPersonas(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("StartDeltaPersonas failed: %v", err)
	}
	t.Cleanup(delta.Close)

	byName := make(map[string]personas.BoundPersona, len(core.Bound)+len(delta.Bound))
	for _, bp := range core.Bound {
		byName[bp.Spec.Name] = bp
	}
	for _, bp := range delta.Bound {
		byName[bp.Spec.Name] = bp
	}

	tmpDir := t.TempDir()
	store, err := api.OpenStore(filepath.Join(tmpDir, "qauditd.db"))
	if err != nil {
		t.Fatalf("api.OpenStore failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	scanner, err := engine.NewScanner(engine.Config{
		Timeout:         2 * time.Second,
		Offline:         true,
		SkipFingerprint: true,
		Concurrency:     16,
		VulnCorrelator:  wireOnlyCorrelator{},
	})
	if err != nil {
		t.Fatalf("engine.NewScanner failed: %v", err)
	}
	t.Cleanup(scanner.Close)

	mcpSrv := mcp.NewServer(mcp.Config{
		Version:        "2026.12.0-integration",
		Scope:          &mcp.ScopePolicy{AllowPrivate: true},
		VulnMatcher:    nil,
		DefaultTimeout: 2 * time.Second,
	})
	mcpHTTP, err := mcpSrv.HTTPHandler(mcp.HTTPOptions{
		BindAddress:          "127.0.0.1:0",
		AllowUnauthenticated: true,
		JSONResponse:         true,
	})
	if err != nil {
		t.Fatalf("mcpSrv.HTTPHandler failed: %v", err)
	}

	apiSrv := api.NewServer("2026.12.0-integration", scanner, store)
	apiSrv.Correlator = wireOnlyCorrelator{}
	apiSrv.MCPHandler = mcpHTTP

	// Verify apiSrv.ListenAndServe lifecycle on 127.0.0.1:0 directly.
	listenCtx, listenCancel := context.WithCancel(ctx)
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- apiSrv.ListenAndServe(listenCtx, "127.0.0.1:0")
	}()
	t.Cleanup(func() {
		listenCancel()
		if lerr := <-listenErrCh; lerr != nil {
			t.Errorf("apiSrv.ListenAndServe returned error: %v", lerr)
		}
	})

	// Primary HTTP/2 REST + SSE + /mcp endpoint with known ephemeral URL.
	ts := httptest.NewUnstartedServer(apiSrv.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)

	rpcHandler := &rpc.Handler{
		Version: "2026.12.0-integration",
		Scanner: scanner,
	}

	// Unix socket JSON-RPC 2.0 server (keep path short for macOS 104-byte sun_path limit).
	sockDir, err := os.MkdirTemp("/tmp", "qaudit-int-*")
	if err != nil {
		t.Fatalf("MkdirTemp sockDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "qaudit.sock")
	udsErrCh := make(chan error, 1)
	go func() {
		udsErrCh <- rpcHandler.ListenAndServeUnix(ctx, sockPath)
	}()
	t.Cleanup(func() {
		cancel()
		if uerr := <-udsErrCh; uerr != nil {
			t.Errorf("ListenAndServeUnix error: %v", uerr)
		}
	})
	waitForUnixSocket(t, sockPath)

	// gRPC server on 127.0.0.1:0.
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen grpc: %v", err)
	}
	gs := rpc.NewGRPCServer(rpcHandler)
	t.Cleanup(gs.Stop)
	go func() {
		_ = gs.Serve(grpcLn)
	}()

	return &integrationStack{
		repoRoot:   findRepoRoot(t),
		personas:   byName,
		apiURL:     ts.URL,
		httpClient: ts.Client(),
		sockPath:   sockPath,
		grpcAddr:   grpcLn.Addr().String(),
		goBin:      resolveGoBinary(t),
	}
}

func waitForUnixSocket(t *testing.T, sockPath string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Unix socket %s", sockPath)
}

func hasFindingRule(findings []model.Finding, ruleID string) bool {
	return slices.ContainsFunc(findings, func(f model.Finding) bool {
		return f.RuleID == ruleID
	})
}

func TestIntegrationsLiveRangeAndDaemon(t *testing.T) {
	st := startIntegrationStack(t)

	t.Run("NmapNSE", func(t *testing.T) {
		testNmapIntegration(t, st)
	})
	t.Run("BurpMontoyaREST", func(t *testing.T) {
		testBurpSuiteIntegration(t, st)
	})
	t.Run("MetasploitExternalModule", func(t *testing.T) {
		testMetasploitIntegration(t, st)
	})
	t.Run("CABIFFI", func(t *testing.T) {
		testCABIFFIIntegration(t, st)
	})
	t.Run("GRPCAndMCPStreamableHTTP", func(t *testing.T) {
		testGRPCAndMCPIntegration(t, st)
	})

	if os.Getenv("QAUDIT_FORGE_MANIFEST") != "" || os.Getenv("QAUDITD_URL") != "" {
		t.Run("ExternalRangeAndDaemon", func(t *testing.T) {
			testExternalRangeAndDaemon(t, st.repoRoot)
		})
	}
}

func testNmapIntegration(t *testing.T, st *integrationStack) {
	nsePath := filepath.Join(st.repoRoot, "integrations", "nmap", "qaudit.nse")
	rawNSE, err := os.ReadFile(nsePath)
	if err != nil {
		t.Fatalf("read %s: %v", nsePath, err)
	}
	if !strings.Contains(string(rawNSE), "query_unix_socket") || !strings.Contains(string(rawNSE), `method = "scan"`) {
		t.Fatalf("qaudit.nse missing expected JSON-RPC scan logic")
	}

	if luacPath, err := exec.LookPath("luac"); err == nil {
		cmd := exec.Command(luacPath, "-p", nsePath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("luac -p %s failed: %v\n%s", nsePath, err, string(out))
		}
	}

	webpki := st.personas["webpki-2027-timebomb"]
	terrapin := st.personas["ssh-vendor-terrapin"]

	callUDS := func(id int, targets []string, ports []uint16) []model.ScanResult {
		t.Helper()
		conn, err := net.DialTimeout("unix", st.sockPath, 2*time.Second)
		if err != nil {
			t.Fatalf("dial unix %s: %v", st.sockPath, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "scan",
			"params": map[string]any{
				"targets":  targets,
				"ports":    ports,
				"policies": []string{"cabf-2026"},
				"offline":  true,
			},
		}
		payload, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal json-rpc req: %v", err)
		}
		if _, err := conn.Write(append(payload, '\n')); err != nil {
			t.Fatalf("write json-rpc req: %v", err)
		}

		reader := bufio.NewReader(conn)
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read json-rpc response: %v", err)
		}
		var resp struct {
			JSONRPC string             `json:"jsonrpc"`
			ID      int                `json:"id"`
			Result  []model.ScanResult `json:"result"`
			Error   *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("unmarshal json-rpc response %q: %v", string(line), err)
		}
		if resp.Error != nil {
			t.Fatalf("json-rpc error %d: %s", resp.Error.Code, resp.Error.Message)
		}
		if len(resp.Result) != 1 {
			t.Fatalf("expected 1 scan result, got %d (%s)", len(resp.Result), string(line))
		}
		return resp.Result
	}

	tlsRes := callUDS(1, []string{fmt.Sprintf("%s:%d", webpki.Target.IP, webpki.Target.Port)}, []uint16{webpki.Target.Port})
	if tlsRes[0].Transcript.TLS == nil || len(tlsRes[0].Transcript.TLS.Certificates) == 0 {
		t.Fatalf("expected TLS transcript with certificates on webpki-2027-timebomb via UDS, got %+v", tlsRes[0].Transcript.TLS)
	}

	sshRes := callUDS(2, []string{fmt.Sprintf("ssh://%s:%d", terrapin.Target.IP, terrapin.Target.Port)}, []uint16{terrapin.Target.Port})
	if sshRes[0].Transcript.SSH == nil {
		t.Fatalf("expected SSH transcript on ssh-vendor-terrapin via UDS, got %+v", sshRes[0].Transcript.SSH)
	}

	if nmapPath, err := exec.LookPath("nmap"); err == nil {
		t.Run("NmapCLI", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(
				ctx,
				nmapPath,
				"-Pn",
				"-p", fmt.Sprintf("%d", webpki.Target.Port),
				"--script", "+"+nsePath,
				"--script-args", fmt.Sprintf("qaudit.sock=%s,qaudit.offline=true", st.sockPath),
				webpki.Target.IP,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("nmap execution failed: %v\n%s", err, string(out))
			}
			outStr := string(out)
			if !strings.Contains(outStr, "qaudit:") {
				t.Fatalf("expected nmap qaudit.nse output to report qaudit:, got:\n%s", outStr)
			}
		})
	}
}

func testBurpSuiteIntegration(t *testing.T, st *integrationStack) {
	javaPath := filepath.Join(st.repoRoot, "integrations", "burpsuite", "src", "main", "java", "cloud", "gofaster", "qaudit", "QAuditMontoyaExtension.java")
	rawJava, err := os.ReadFile(javaPath)
	if err != nil {
		t.Fatalf("read Montoya extension: %v", err)
	}
	if !strings.Contains(string(rawJava), "/api/v1/scans") {
		t.Fatalf("QAuditMontoyaExtension.java missing /api/v1/scans invocation")
	}

	targets := []struct {
		personaName string
	}{
		{"webpki-2027-timebomb"},
		{"obsolete-pq-debt"},
		{"middlebox-pmtud-hell"},
	}

	for _, tc := range targets {
		bp, ok := st.personas[tc.personaName]
		if !ok {
			t.Fatalf("missing persona %q", tc.personaName)
		}

		// POST /api/v1/scans (matches QAuditMontoyaExtension.queryHttpRest)
		payload, _ := json.Marshal(map[string]any{
			"targets": []string{bp.Target.IP},
			"ports":   []uint16{bp.Target.Port},
		})
		resp, err := st.httpClient.Post(st.apiURL+"/api/v1/scans", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("POST /api/v1/scans for %s: %v", tc.personaName, err)
		}
		var created struct {
			ScanID      string             `json:"scan_id"`
			TargetCount int                `json:"target_count"`
			Results     []model.ScanResult `json:"results"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&created)
		_ = resp.Body.Close()
		if decErr != nil {
			t.Fatalf("decode POST /api/v1/scans for %s: %v", tc.personaName, decErr)
		}
		if resp.StatusCode != http.StatusCreated || resp.ProtoMajor != 2 || created.ScanID == "" || len(created.Results) != 1 {
			t.Fatalf("POST /api/v1/scans %s failed: status=%d proto=%s body=%+v", tc.personaName, resp.StatusCode, resp.Proto, created)
		}
		if created.Results[0].Transcript.TLS == nil && tc.personaName != "middlebox-pmtud-hell" {
			t.Fatalf("persona %s missing TLS transcript", tc.personaName)
		}

		// GET /api/v1/scans/{id}/cbom
		cbomResp, err := st.httpClient.Get(st.apiURL + "/api/v1/scans/" + created.ScanID + "/cbom")
		if err != nil {
			t.Fatalf("GET /cbom %s: %v", tc.personaName, err)
		}
		cbomBody, _ := io.ReadAll(cbomResp.Body)
		_ = cbomResp.Body.Close()
		if cbomResp.StatusCode != http.StatusOK || cbomResp.ProtoMajor != 2 || !strings.Contains(string(cbomBody), `"CycloneDX"`) || !strings.Contains(string(cbomBody), `"1.7"`) {
			t.Fatalf("GET /cbom %s invalid: status=%d proto=%s body=%s", tc.personaName, cbomResp.StatusCode, cbomResp.Proto, string(cbomBody))
		}

		// GET /api/v1/scans/{id}/sarif
		sarifResp, err := st.httpClient.Get(st.apiURL + "/api/v1/scans/" + created.ScanID + "/sarif")
		if err != nil {
			t.Fatalf("GET /sarif %s: %v", tc.personaName, err)
		}
		sarifBody, _ := io.ReadAll(sarifResp.Body)
		_ = sarifResp.Body.Close()
		if sarifResp.StatusCode != http.StatusOK || sarifResp.ProtoMajor != 2 || !strings.Contains(string(sarifBody), `"2.1.0"`) {
			t.Fatalf("GET /sarif %s invalid: status=%d proto=%s body=%s", tc.personaName, sarifResp.StatusCode, sarifResp.Proto, string(sarifBody))
		}

		// GET /api/v1/scans/{id}/events (SSE)
		evResp, err := st.httpClient.Get(st.apiURL + "/api/v1/scans/" + created.ScanID + "/events")
		if err != nil {
			t.Fatalf("GET /events %s: %v", tc.personaName, err)
		}
		evBody, _ := io.ReadAll(evResp.Body)
		_ = evResp.Body.Close()
		if evResp.StatusCode != http.StatusOK || !strings.Contains(string(evBody), "event: scan_completed") || !strings.Contains(string(evBody), created.ScanID) {
			t.Fatalf("GET /events %s invalid: status=%d body=%s", tc.personaName, evResp.StatusCode, string(evBody))
		}
	}

	if gradlePath, err := exec.LookPath("gradle"); err == nil {
		t.Run("GradleCompileJava", func(t *testing.T) {
			burpDir := filepath.Join(st.repoRoot, "integrations", "burpsuite")
			cmd := exec.Command(gradlePath, "--no-daemon", "--offline", "compileJava")
			cmd.Dir = burpDir
			if out, err := cmd.CombinedOutput(); err != nil {
				// Retry online if Gradle cache wasn't pre-populated in container
				cmdOnline := exec.Command(gradlePath, "--no-daemon", "compileJava")
				cmdOnline.Dir = burpDir
				if out2, err2 := cmdOnline.CombinedOutput(); err2 != nil {
					t.Fatalf("gradle compileJava failed (offline=%v: %s; online=%v: %s)", err, string(out), err2, string(out2))
				}
			}
		})
	} else {
		javacPath, skippedReason, err := resolveJavac(runtime.GOOS)
		if err != nil || skippedReason != "" || javacPath != "" {
			t.Run("JavacVersionCheck", func(t *testing.T) {
				if err != nil {
					t.Fatal(err)
				}
				if skippedReason != "" {
					t.Skip(skippedReason)
				}
				t.Logf("resolved javac: %s", javacPath)
			})
		}
	}
}

func testMetasploitIntegration(t *testing.T, st *integrationStack) {
	tmpDir := t.TempDir()
	msfBin := filepath.Join(tmpDir, "msf_qaudit_compliance")
	msfSrc := filepath.Join(st.repoRoot, "integrations", "metasploit", "qaudit_compliance.go")

	buildCmd := exec.Command(st.goBin, "build", "-o", msfBin, msfSrc)
	buildCmd.Dir = st.repoRoot
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build msf_qaudit_compliance failed: %v\n%s", err, string(out))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, msfBin)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start msf binary: %v", err)
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 4<<20)

	sendRPC := func(id int, method string, params any) map[string]any {
		t.Helper()
		frame, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})
		if err != nil {
			t.Fatalf("marshal msf rpc: %v", err)
		}
		if _, err := stdin.Write(append(frame, '\n')); err != nil {
			t.Fatalf("write msf rpc: %v", err)
		}
		for scanner.Scan() {
			var msg map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
				t.Fatalf("invalid JSON from msf subprocess: %q (%v)", scanner.Text(), err)
			}
			// Ignore asynchronous notifications without an "id" if any.
			if _, hasID := msg["id"]; !hasID {
				continue
			}
			if errObj, hasErr := msg["error"]; hasErr && errObj != nil {
				t.Fatalf("msf %s error: %v", method, errObj)
			}
			res, ok := msg["result"].(map[string]any)
			if !ok {
				t.Fatalf("msf %s missing result object: %v", method, msg)
			}
			return res
		}
		t.Fatalf("msf stdout closed before %s reply (err=%v stderr=%s)", method, scanner.Err(), stderr.String())
		return nil
	}

	// 1. describe
	desc := sendRPC(1, "describe", map[string]any{})
	if desc["type"] != "single_scanner" || desc["license"] != "Apache-2.0" {
		t.Fatalf("unexpected msf describe metadata: %+v", desc)
	}

	// 2. check against ssh-vendor-terrapin
	terrapin := st.personas["ssh-vendor-terrapin"]
	chkSSH := sendRPC(2, "check", map[string]any{
		"rhosts":    terrapin.Target.IP,
		"rport":     terrapin.Target.Port,
		"transport": "ssh",
		"offline":   true,
	})
	if chkSSH["non_exploitative"] != true || chkSSH["code"] != "appears" {
		t.Fatalf("expected non_exploitative=true & code=appears for ssh-vendor-terrapin, got %+v", chkSSH)
	}

	// 3. run against webpki-2027-timebomb
	webpki := st.personas["webpki-2027-timebomb"]
	runTLS := sendRPC(3, "run", map[string]any{
		"rhosts":    webpki.Target.IP,
		"rport":     webpki.Target.Port,
		"transport": "tls",
		"offline":   true,
	})
	if runTLS["non_exploitative"] != true || runTLS["compliant"] != false {
		t.Fatalf("expected non_exploitative=true & compliant=false for webpki-2027-timebomb, got %+v", runTLS)
	}
	rawRun, _ := json.Marshal(runTLS)
	if !strings.Contains(string(rawRun), `"results"`) {
		t.Fatalf("expected results in msf run result: %s", string(rawRun))
	}

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("msf subprocess exit failed: %v (stderr=%s)", err, stderr.String())
	}
}

func testCABIFFIIntegration(t *testing.T, st *integrationStack) {
	gccPath, err := exec.LookPath("gcc")
	if err != nil {
		t.Fatalf("gcc not found in PATH: %v", err)
	}

	tmpDir := t.TempDir()
	soPath := filepath.Join(tmpDir, "libqaudit.so")
	headerPath := filepath.Join(tmpDir, "libqaudit.h")

	buildCmd := exec.Command(st.goBin, "build", "-buildmode=c-shared", "-o", soPath, "./cmd/libqaudit")
	buildCmd.Dir = st.repoRoot
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build libqaudit.so failed: %v\n%s", err, string(out))
	}
	headerBytes, err := os.ReadFile(headerPath)
	if err != nil {
		t.Fatalf("expected generated header %s: %v", headerPath, err)
	}
	if !strings.Contains(string(headerBytes), "QAuditScanJSON") || !strings.Contains(string(headerBytes), "QAuditFree") {
		t.Fatalf("libqaudit.h missing expected exports")
	}

	cHarnessSrc := filepath.Join(tmpDir, "ffi_harness.c")
	cCode := `#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include "libqaudit.h"

typedef char* (*scan_fn_t)(char*);
typedef void (*free_fn_t)(char*);

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <libqaudit.so> <request_json>\n", argv[0]);
        return 2;
    }
    void* handle = dlopen(argv[1], RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 3;
    }
    scan_fn_t scan_fn = (scan_fn_t)dlsym(handle, "QAuditScanJSON");
    free_fn_t free_fn = (free_fn_t)dlsym(handle, "QAuditFree");
    if (!scan_fn || !free_fn) {
        fprintf(stderr, "dlsym failed\n");
        dlclose(handle);
        return 4;
    }
    char* out = scan_fn(argv[2]);
    if (!out) {
        fprintf(stderr, "QAuditScanJSON returned NULL\n");
        dlclose(handle);
        return 5;
    }
    printf("%s\n", out);
    free_fn(out);
    dlclose(handle);
    return 0;
}
`
	if err := os.WriteFile(cHarnessSrc, []byte(cCode), 0o600); err != nil {
		t.Fatalf("write C harness: %v", err)
	}

	cHarnessBin := filepath.Join(tmpDir, "ffi_harness")
	gccCmd := exec.Command(gccPath, "-O2", "-Wall", "-Wextra", "-Werror", "-I"+tmpDir, cHarnessSrc, "-ldl", "-o", cHarnessBin)
	if out, err := gccCmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc compile ffi_harness failed: %v\n%s", err, string(out))
	}

	webpki := st.personas["webpki-2027-timebomb"]
	reqJSON, _ := json.Marshal(map[string]any{
		"targets": []string{webpki.Target.IP},
		"ports":   []uint16{webpki.Target.Port},
		"offline": true,
	})

	runCmd := exec.Command(cHarnessBin, soPath, string(reqJSON))
	out, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ffi_harness execution failed: %v\n%s", err, string(out))
	}

	var parsed struct {
		TargetCount int                `json:"target_count"`
		Results     []model.ScanResult `json:"results"`
		Error       string             `json:"error"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal C-ABI FFI JSON output %q: %v", string(out), err)
	}
	if parsed.Error != "" || parsed.TargetCount != 1 || len(parsed.Results) != 1 {
		t.Fatalf("unexpected C-ABI FFI scan response: %+v", parsed)
	}
	if parsed.Results[0].Transcript.TLS == nil {
		t.Fatalf("C-ABI FFI scan missing TLS transcript: %+v", parsed.Results[0])
	}
}

func testGRPCAndMCPIntegration(t *testing.T, st *integrationStack) {
	webpki := st.personas["webpki-2027-timebomb"]
	encoding.RegisterCodec(grpcJSONCodec{})

	// 1. Live gRPC Health + Scan
	cc, err := grpc.NewClient(
		st.grpcAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(grpcJSONCodec{})),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer cc.Close()

	var health rpc.HealthResponse
	if err := cc.Invoke(context.Background(), "/qaudit.v1.QAuditService/Health", &rpc.HealthRequest{}, &health); err != nil {
		t.Fatalf("gRPC Health failed: %v", err)
	}
	if health.Status != "ok" {
		t.Fatalf("unexpected gRPC Health status: %+v", health)
	}

	var scanResp rpc.ScanResponse
	if err := cc.Invoke(context.Background(), "/qaudit.v1.QAuditService/Scan", &rpc.ScanRequest{
		Targets: []string{webpki.Target.IP},
		Ports:   []uint16{webpki.Target.Port},
		Offline: true,
	}, &scanResp); err != nil {
		t.Fatalf("gRPC Scan failed: %v", err)
	}
	if len(scanResp.Results) != 1 || scanResp.Results[0].Transcript.TLS == nil {
		t.Fatalf("unexpected gRPC Scan response: %+v", scanResp)
	}

	// 2. Live MCP Streamable HTTP tools/call (scan_endpoint) over /mcp
	mcpPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
				"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "integration-tests", "version": "1.0"},
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			},
			"name": "scan_endpoint",
			"arguments": map[string]any{
				"target":  webpki.Target.IP,
				"port":    webpki.Target.Port,
				"offline": true,
			},
		},
	})
	req, err := http.NewRequest(http.MethodPost, st.apiURL+"/mcp", bytes.NewReader(mcpPayload))
	if err != nil {
		t.Fatalf("build MCP request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "scan_endpoint")

	resp, err := st.httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST /mcp failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp status=%d body=%s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Mcp-Name") != "scan_endpoint" {
		t.Fatalf("expected Mcp-Name=scan_endpoint, got %q", resp.Header.Get("Mcp-Name"))
	}

	var mcpRPC struct {
		Result struct {
			StructuredContent mcp.ScanEndpointOutput `json:"structuredContent"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &mcpRPC); err != nil {
		t.Fatalf("unmarshal MCP response %q: %v", string(body), err)
	}
	if mcpRPC.Error != nil {
		t.Fatalf("MCP tools/call error %d: %s", mcpRPC.Error.Code, mcpRPC.Error.Message)
	}
	out := mcpRPC.Result.StructuredContent
	if out.ScanID == "" || len(out.ResourceLinks) == 0 {
		t.Fatalf("MCP ScanTargetOutput missing ScanID or ResourceLinks: %+v", out)
	}
	if !strings.Contains(out.SanitizedWire.LeafSubject, "<untrusted_wire_data>") {
		t.Fatalf("expected MCP06 <untrusted_wire_data> wrapper on LeafSubject, got %q", out.SanitizedWire.LeafSubject)
	}
}

// testExternalRangeAndDaemon validates live external container / Firecracker microVM
// endpoints when QAUDIT_FORGE_MANIFEST and QAUDITD_URL / QAUDIT_GRPC_ADDR / QAUDIT_SOCK are provided.
func testExternalRangeAndDaemon(t *testing.T, repoRoot string) {
	manifestPath := os.Getenv("QAUDIT_FORGE_MANIFEST")
	if manifestPath == "" {
		return
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read external manifest %s: %v", manifestPath, err)
	}
	var manifest oracle.TruthManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("parse external manifest: %v", err)
	}
	if err := manifest.VerifySignature(); err != nil {
		t.Fatalf("external manifest signature invalid: %v", err)
	}

	forgeHost := os.Getenv("QAUDIT_FORGE_HOST")
	personaMap := make(map[string]oracle.PersonaSpec, len(manifest.Personas))
	for _, p := range manifest.Personas {
		if forgeHost != "" {
			p.IP = forgeHost
		}
		personaMap[p.Name] = p
	}
	webpki, ok := personaMap["webpki-2027-timebomb"]
	if !ok {
		t.Fatalf("external manifest missing webpki-2027-timebomb")
	}

	if baseURL := strings.TrimRight(os.Getenv("QAUDITD_URL"), "/"); baseURL != "" {
		payload, _ := json.Marshal(map[string]any{
			"targets": []string{webpki.IP},
			"ports":   []uint16{webpki.Port},
		})
		resp, err := http.Post(baseURL+"/api/v1/scans", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("external REST POST /api/v1/scans failed: %v", err)
		}
		var created struct {
			ScanID  string             `json:"scan_id"`
			Results []model.ScanResult `json:"results"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&created)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated || len(created.Results) != 1 || created.Results[0].Transcript.TLS == nil {
			t.Fatalf("external REST scan failed: status=%d body=%+v", resp.StatusCode, created)
		}
	}

	if grpcAddr := os.Getenv("QAUDIT_GRPC_ADDR"); grpcAddr != "" {
		encoding.RegisterCodec(grpcJSONCodec{})
		cc, err := grpc.NewClient(
			grpcAddr,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithDefaultCallOptions(grpc.ForceCodec(grpcJSONCodec{})),
		)
		if err != nil {
			t.Fatalf("external gRPC dial %s: %v", grpcAddr, err)
		}
		defer cc.Close()
		var scanResp rpc.ScanResponse
		if err := cc.Invoke(context.Background(), "/qaudit.v1.QAuditService/Scan", &rpc.ScanRequest{
			Targets: []string{webpki.IP},
			Ports:   []uint16{webpki.Port},
			Offline: true,
		}, &scanResp); err != nil {
			t.Fatalf("external gRPC Scan failed: %v", err)
		}
		if len(scanResp.Results) != 1 || scanResp.Results[0].Transcript.TLS == nil {
			t.Fatalf("external gRPC Scan missing TLS transcript: %+v", scanResp)
		}
	}

	if sockPath := os.Getenv("QAUDIT_SOCK"); sockPath != "" {
		if nmapPath, err := exec.LookPath("nmap"); err == nil {
			nsePath := filepath.Join(repoRoot, "integrations", "nmap", "qaudit.nse")
			cmd := exec.Command(
				nmapPath, "-Pn",
				"-p", fmt.Sprintf("%d", webpki.Port),
				"--script", "+"+nsePath,
				"--script-args", fmt.Sprintf("qaudit.sock=%s,qaudit.offline=true", sockPath),
				webpki.IP,
			)
			if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "CABF-SC081-VALIDITY") {
				t.Fatalf("external nmap check failed: err=%v out=%s", err, string(out))
			}
		}
	}
}

// resolveJavac locates a working javac binary on PATH, skipping Apple's
// /usr/bin/javac stub when no Java Runtime is configured on macOS.
func resolveJavac(goos string) (bin string, skippedReason string, err error) {
	binName := "javac"
	if goos == "windows" {
		binName = "javac.exe"
	}

	var candidates []string
	if pathEnv := os.Getenv("PATH"); pathEnv != "" {
		seen := make(map[string]bool)
		for _, dir := range filepath.SplitList(pathEnv) {
			if dir == "" {
				continue
			}
			candidate := filepath.Clean(filepath.Join(dir, binName))
			if seen[candidate] {
				continue
			}
			seen[candidate] = true
			info, statErr := os.Stat(candidate)
			if statErr != nil || info.IsDir() {
				continue
			}
			if goos != "windows" && info.Mode()&0o111 == 0 {
				continue
			}
			candidates = append(candidates, candidate)
		}
	} else if p, lookErr := exec.LookPath(binName); lookErr == nil {
		candidates = append(candidates, p)
	}

	var sawDarwinStub bool
	var firstErr error
	for _, candidate := range candidates {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, runErr := exec.CommandContext(ctx, candidate, "-version").CombinedOutput()
		cancel()
		if runErr == nil {
			return candidate, "", nil
		}
		if goos == "darwin" && strings.Contains(string(out), "Unable to locate a Java Runtime") {
			sawDarwinStub = true
			continue
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("javac -version (%s) failed: %w (%s)", candidate, runErr, strings.TrimSpace(string(out)))
		}
	}

	if firstErr != nil {
		return "", "", firstErr
	}
	if sawDarwinStub {
		return "", "macOS /usr/bin/javac stub present without a configured Java Runtime", nil
	}
	return "", "", nil
}

func TestResolveJavac(t *testing.T) {
	writeFakeJavac := func(t *testing.T, script string) string {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "javac")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatalf("write fake javac: %v", err)
		}
		return dir
	}

	stubDir := writeFakeJavac(t, `echo "The operation couldn’t be completed. Unable to locate a Java Runtime." >&2; exit 1`)
	realDir := writeFakeJavac(t, `echo "javac 21.0.1"; exit 0`)
	brokenDir := writeFakeJavac(t, `echo "javac: internal error" >&2; exit 2`)

	t.Run("RealJavacAfterDarwinStub", func(t *testing.T) {
		t.Setenv("PATH", stubDir+string(os.PathListSeparator)+realDir)
		bin, skipped, err := resolveJavac("darwin")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if skipped != "" {
			t.Fatalf("unexpected skip: %q", skipped)
		}
		if want := filepath.Join(realDir, "javac"); bin != want {
			t.Fatalf("got bin %q, want %q", bin, want)
		}
	})

	t.Run("StubOnlyOnDarwin", func(t *testing.T) {
		t.Setenv("PATH", stubDir)
		bin, skipped, err := resolveJavac("darwin")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if bin != "" {
			t.Fatalf("expected empty bin, got %q", bin)
		}
		if skipped == "" {
			t.Fatal("expected non-empty skippedReason")
		}
	})

	t.Run("BrokenJavacError", func(t *testing.T) {
		t.Setenv("PATH", brokenDir)
		if _, _, err := resolveJavac("darwin"); err == nil {
			t.Fatal("expected error for broken javac, got nil")
		}
	})
}
