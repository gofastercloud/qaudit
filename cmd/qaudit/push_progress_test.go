package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestValidatePushConfig(t *testing.T) {
	if _, err := validatePushConfig("http://insecure.example.com/cbom", nil); err == nil {
		t.Fatalf("expected error for non-https --push-cbom URL")
	}
	if _, err := validatePushConfig("https://example.com/cbom", []string{"BadHeaderNoColon"}); err == nil {
		t.Fatalf("expected error for malformed --push-header")
	}
	hdrs, err := validatePushConfig("https://example.com/cbom", []string{"X-Tenant: acme", "X-Env: prod"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hdrs) != 2 || hdrs[0].Key != "X-Tenant" || hdrs[0].Value != "acme" {
		t.Fatalf("unexpected parsed headers: %+v", hdrs)
	}
}

func TestPushCBOMWithClient_HermeticTLS(t *testing.T) {
	var gotMethod, gotCT, gotAuth, gotCustom string
	var gotBody []byte

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Scan-Source")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	t.Setenv("QAUDIT_TEST_TOKEN", "secret-token-123")
	res := []model.ScanResult{
		{
			Target: model.Target{IP: "192.0.2.1", FQDN: "api.example.com", Port: 443, Transport: model.TransportTLS},
			Transcript: model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					NegotiatedVersion: "TLS 1.3",
					NegotiatedCipher:  "TLS_AES_256_GCM_SHA384",
					NegotiatedGroup:   "X25519MLKEM768",
				},
			},
		},
	}

	err := pushCBOMWithClient(
		context.Background(),
		srv.Client(),
		srv.URL+"/api/cbom",
		"QAUDIT_TEST_TOKEN",
		[]pushHeader{{Key: "X-Scan-Source", Value: "ci-runner"}},
		cdx.TLPClassificationGreen,
		res,
	)
	if err != nil {
		t.Fatalf("pushCBOMWithClient failed: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	if gotCT != pushContentType {
		t.Fatalf("Content-Type = %q, want %q", gotCT, pushContentType)
	}
	if gotAuth != "Bearer secret-token-123" {
		t.Fatalf("Authorization = %q, want Bearer secret-token-123", gotAuth)
	}
	if gotCustom != "ci-runner" {
		t.Fatalf("X-Scan-Source = %q, want ci-runner", gotCustom)
	}

	var parsed map[string]any
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatalf("pushed body is not valid JSON: %v", err)
	}
	if parsed["specVersion"] != "1.7" {
		t.Fatalf("specVersion = %v, want 1.7", parsed["specVersion"])
	}
}

func TestPushCBOMWithClient_ErrorBoundedBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(strings.Repeat("E", 8192)))
	}))
	defer srv.Close()

	err := pushCBOMWithClient(context.Background(), srv.Client(), srv.URL, "", nil, "", nil)
	if err == nil {
		t.Fatalf("expected error on HTTP 502")
	}
	if !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("expected HTTP 502 in error, got %v", err)
	}
	if len(err.Error()) > maxPushErrBodyBytes+100 {
		t.Fatalf("expected bounded error body, got len=%d", len(err.Error()))
	}
}

func TestProgressReporter_AutoDisableAndFormat(t *testing.T) {
	var buf bytes.Buffer
	if shouldEnableProgress(&buf, false) {
		t.Fatalf("expected progress disabled on non-TTY bytes.Buffer")
	}
	t.Setenv("NO_COLOR", "1")
	if shouldEnableProgress(os.Stderr, false) {
		t.Fatalf("expected progress disabled when NO_COLOR is set")
	}
	t.Setenv("NO_COLOR", "")
	if shouldEnableProgress(os.Stderr, true) {
		t.Fatalf("expected progress disabled when --quiet is true")
	}

	line := formatProgressLine(model.ProgressEvent{
		Phase:            model.PhaseProbe,
		CompletedTargets: 5,
		TotalTargets:     10,
		CoalescedHits:    3,
		CurrentTarget:    "api.example.com",
		Elapsed:          250 * time.Millisecond,
	})
	if !strings.Contains(line, "50%") || !strings.Contains(line, "PROBE") || !strings.Contains(line, "coalesced:3") {
		t.Fatalf("unexpected progress line: %q", line)
	}
}

func TestCLI_CoalesceMutualExclusion(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"scan", "--coalesce", "--no-coalesce", "example.com"}, ioStreams{
		in:  strings.NewReader(""),
		out: &out,
		err: &errBuf,
	})
	if code != exitConfigError {
		t.Fatalf("expected exitConfigError (%d), got %d (stderr=%s)", exitConfigError, code, errBuf.String())
	}
}
