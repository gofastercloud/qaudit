package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
)

const (
	defaultPushTokenEnv = "QAUDIT_PUSH_TOKEN"
	pushContentType     = "application/vnd.cyclonedx+json; version=1.7"
	pushTimeout         = 30 * time.Second
	maxPushErrBodyBytes = 4096
)

type pushHeader struct {
	Key   string
	Value string
}

func validatePushConfig(pushURL string, rawHeaders []string) ([]pushHeader, error) {
	if pushURL == "" {
		return nil, nil
	}
	u, err := url.Parse(pushURL)
	if err != nil {
		return nil, fmt.Errorf("invalid --push-cbom URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, errors.New("--push-cbom requires an https:// URL with a valid host")
	}
	headers := make([]pushHeader, 0, len(rawHeaders))
	for _, h := range rawHeaders {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			return nil, fmt.Errorf("invalid --push-header %q (expected Key: Value)", h)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("invalid --push-header %q", h)
		}
		headers = append(headers, pushHeader{Key: k, Value: v})
	}
	return headers, nil
}

func pushCBOM(
	ctx context.Context,
	pushURL string,
	tokenEnv string,
	headers []pushHeader,
	tlp cdx.TLPClassification,
	results []model.ScanResult,
) error {
	client := &http.Client{
		Timeout: pushTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
		},
	}
	return pushCBOMWithClient(ctx, client, pushURL, tokenEnv, headers, tlp, results)
}

func pushCBOMWithClient(
	ctx context.Context,
	client *http.Client,
	pushURL string,
	tokenEnv string,
	headers []pushHeader,
	tlp cdx.TLPClassification,
	results []model.ScanResult,
) error {
	if client == nil {
		return errors.New("http client must not be nil")
	}
	if tokenEnv == "" {
		tokenEnv = defaultPushTokenEnv
	}

	var buf bytes.Buffer
	if err := governance.WriteCycloneDX17(&buf, governance.CBOMOptions{
		SpecVersion: "1.7",
		ToolVersion: Version,
		TLP:         tlp,
	}, results...); err != nil {
		return fmt.Errorf("encode cycloneDX 1.7 CBOM: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, pushURL, &buf)
	if err != nil {
		return fmt.Errorf("build push request: %w", err)
	}
	req.Header.Set("Content-Type", pushContentType)
	if token := strings.TrimSpace(os.Getenv(tokenEnv)); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for _, h := range headers {
		req.Header.Add(h.Key, h.Value)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("push CBOM to %s: %w", pushURL, err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPushErrBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			return fmt.Errorf("push CBOM failed with HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("push CBOM failed with HTTP %d: %s", resp.StatusCode, msg)
	}
	return nil
}
