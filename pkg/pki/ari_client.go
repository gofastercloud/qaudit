package pki

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BuildARICertID computes the exact RFC 9773 ACME ARI CertID:
// base64url_nopad(AKI.keyIdentifier) + "." + base64url_nopad(DER_INTEGER_Body(Serial))
// preserving the ASN.1 signed-integer leading 0x00 pad byte when MSB >= 0x80.
func BuildARICertID(akiKeyID []byte, serialDERBody []byte) (string, error) {
	if len(akiKeyID) == 0 || len(serialDERBody) == 0 {
		return "", errors.New("ari: AKI and serial bytes required")
	}
	akiB64 := base64.RawURLEncoding.EncodeToString(akiKeyID)
	serB64 := base64.RawURLEncoding.EncodeToString(serialDERBody)
	return akiB64 + "." + serB64, nil
}

// BuildARICertIDFromCert extracts AKI and raw ASN.1 DER INTEGER body bytes from cert.
func BuildARICertIDFromCert(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.AuthorityKeyId) == 0 {
		return "", errors.New("ari: certificate missing AuthorityKeyId")
	}
	serialBody, err := extractDERSerialBody(cert.RawTBSCertificate)
	if err != nil {
		// Fallback to big.Int signed-two's-complement positive encoding
		b := cert.SerialNumber.Bytes()
		if len(b) == 0 {
			b = []byte{0x00}
		} else if b[0]&0x80 != 0 {
			b = append([]byte{0x00}, b...)
		}
		serialBody = b
	}
	return BuildARICertID(cert.AuthorityKeyId, serialBody)
}

func extractDERSerialBody(tbsRaw []byte) ([]byte, error) {
	var tbs struct {
		Version asn1.RawValue `asn1:"optional,explicit,tag:0"`
		Serial  asn1.RawValue
	}
	if _, err := asn1.Unmarshal(tbsRaw, &tbs); err != nil {
		return nil, err
	}
	if tbs.Serial.Tag != asn1.TagInteger || len(tbs.Serial.Bytes) == 0 {
		return nil, errors.New("ari: invalid serial INTEGER")
	}
	return tbs.Serial.Bytes, nil
}

// ARIResponse models an RFC 9773 renewalInfo JSON response.
type ARIResponse struct {
	SuggestedWindow struct {
		Start time.Time `json:"start"`
		End   time.Time `json:"end"`
	} `json:"suggestedWindow"`
	ExplanationURL  string    `json:"explanationURL,omitempty"`
	EmergencyActive bool      `json:"emergency_active,omitempty"`
	FetchedAt       time.Time `json:"fetched_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// ARIClient caches RFC 9773 GET {renewalInfo}/{CertID} responses honoring Retry-After.
type ARIClient struct {
	httpClient *http.Client
	mu         sync.RWMutex
	cache      map[string]ARIResponse
	sem        chan struct{}
}

// NewARIClient creates a bounded, Retry-After-honoring ARI client.
func NewARIClient(httpClient *http.Client, maxConcurrent int) *ARIClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	if maxConcurrent <= 0 {
		maxConcurrent = 4
	}
	return &ARIClient{
		httpClient: httpClient,
		cache:      make(map[string]ARIResponse),
		sem:        make(chan struct{}, maxConcurrent),
	}
}

// CheckRenewalInfo queries {renewalInfoBase}/{certID} with caching and Retry-After courtesy.
func (c *ARIClient) CheckRenewalInfo(ctx context.Context, renewalInfoBase, certID string, now time.Time) (ARIResponse, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cacheKey := strings.TrimRight(renewalInfoBase, "/") + "/" + certID

	c.mu.RLock()
	if hit, ok := c.cache[cacheKey]; ok && now.Before(hit.ExpiresAt) {
		c.mu.RUnlock()
		return hit, nil
	}
	c.mu.RUnlock()

	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return ARIResponse{}, ctx.Err()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cacheKey, nil)
	if err != nil {
		return ARIResponse{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ARIResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ARIResponse{}, fmt.Errorf("ari HTTP %s", resp.Status)
	}

	var out ARIResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ARIResponse{}, err
	}
	out.FetchedAt = now

	ttl := 6 * time.Hour
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(ra)); err == nil && secs > 0 {
			ttl = time.Duration(secs) * time.Second
		}
	}
	out.ExpiresAt = now.Add(ttl)

	if (!out.SuggestedWindow.End.IsZero() && now.After(out.SuggestedWindow.End)) ||
		(!out.SuggestedWindow.Start.IsZero() && now.After(out.SuggestedWindow.Start) && out.ExplanationURL != "") {
		out.EmergencyActive = true
	}

	c.mu.Lock()
	c.cache[cacheKey] = out
	c.mu.Unlock()
	return out, nil
}
