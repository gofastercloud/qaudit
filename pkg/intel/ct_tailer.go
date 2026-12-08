package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"filippo.io/sunlight"
)

const GoogleCTLogListV3URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

// LogListV3 models Google's log_list/v3/log_list.json including both RFC 6962
// logs and C2SP Static CT tiled_logs.
type LogListV3 struct {
	Version   string       `json:"version"`
	Operators []CTOperator `json:"operators"`
}

// CTOperator owns zero or more legacy logs and/or tiled_logs.
type CTOperator struct {
	Name      string        `json:"name"`
	Logs      []LegacyCTLog `json:"logs,omitempty"`
	TiledLogs []TiledCTLog  `json:"tiled_logs,omitempty"`
}

// LegacyCTLog represents an RFC 6962 CT log entry.
type LegacyCTLog struct {
	Description string `json:"description"`
	LogID       string `json:"log_id"`
	Key         string `json:"key"`
	URL         string `json:"url"`
}

// TiledCTLog represents a C2SP Static CT API (tiled) log entry.
type TiledCTLog struct {
	Description   string `json:"description"`
	LogID         string `json:"log_id"`
	Key           string `json:"key"`
	SubmissionURL string `json:"submission_url"`
	MonitoringURL string `json:"monitoring_url"`
}

// TileLeafInfo captures SANs and metadata decoded from a Static CT tile or RFC 6962 entry.
type TileLeafInfo struct {
	DNSNames   []string
	IsPrecert  bool
	Timestamp  int64
}

// ParseLogListV3 parses log_list.json without assuming an operator's logs array is non-empty.
func ParseLogListV3(data []byte) (*LogListV3, error) {
	var ll LogListV3
	if err := json.Unmarshal(data, &ll); err != nil {
		return nil, err
	}
	return &ll, nil
}

// VerifyLogListSignature verifies log_list.sig (raw or base64 signature) against pubKey.
func VerifyLogListSignature(logListJSON, sigBytes []byte, pubKey crypto.PublicKey) error {
	if len(sigBytes) == 0 {
		return errors.New("ct_tailer: empty log_list signature")
	}
	rawSig := sigBytes
	if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigBytes))); err == nil && len(decoded) > 0 {
		rawSig = decoded
	}
	digest := sha256.Sum256(logListJSON)
	switch k := pubKey.(type) {
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], rawSig); err == nil {
			return nil
		}
		return rsa.VerifyPSS(k, crypto.SHA256, digest[:], rawSig, nil)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest[:], rawSig) {
			return errors.New("ct_tailer: invalid ECDSA log_list signature")
		}
		return nil
	default:
		return fmt.Errorf("ct_tailer: unsupported public key type %T", pubKey)
	}
}

// ParseStaticCTTile decodes a C2SP Static CT data tile (raw or gzipped) using filippo.io/sunlight.
// Exported for FuzzStaticCTTileReader.
func ParseStaticCTTile(tileBytes []byte) ([]TileLeafInfo, error) {
	if len(tileBytes) == 0 {
		return nil, errors.New("ct_tailer: empty static CT tile")
	}
	data := tileBytes
	// Detect gzip magic 0x1f 0x8b
	if len(tileBytes) >= 2 && tileBytes[0] == 0x1f && tileBytes[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(tileBytes))
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		uncompressed, err := io.ReadAll(io.LimitReader(gr, 32<<20))
		if err != nil {
			return nil, err
		}
		data = uncompressed
	}

	var out []TileLeafInfo
	rest := data
	for len(rest) > 0 {
		entry, next, err := sunlight.ReadTileLeafMaybeArchival(rest)
		if err != nil {
			return out, err
		}
		rest = next
		info := TileLeafInfo{
			IsPrecert: entry.IsPrecert,
			Timestamp: entry.Timestamp,
		}
		if len(entry.Certificate) > 0 {
			if cert, err := x509.ParseCertificate(entry.Certificate); err == nil {
				info.DNSNames = append(info.DNSNames, cert.DNSNames...)
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// CTTailer tails both tiled_logs (Static CT API) and legacy logs (RFC 6962).
type CTTailer struct {
	httpClient *http.Client
}

// NewCTTailer creates a dual-protocol CT log tailer.
func NewCTTailer(httpClient *http.Client) *CTTailer {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &CTTailer{httpClient: httpClient}
}

// FetchStaticCTCheckpoint retrieves and parses a Static CT /checkpoint using sunlight.
func (t *CTTailer) FetchStaticCTCheckpoint(ctx context.Context, monitoringURL string) (sunlight.Checkpoint, error) {
	u := strings.TrimRight(monitoringURL, "/") + "/checkpoint"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return sunlight.Checkpoint{}, err
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return sunlight.Checkpoint{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return sunlight.Checkpoint{}, fmt.Errorf("checkpoint HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return sunlight.Checkpoint{}, err
	}
	return sunlight.ParseCheckpoint(string(body))
}

// FetchStaticCTTile retrieves and parses a Static CT /tile/data/... tile.
func (t *CTTailer) FetchStaticCTTile(ctx context.Context, monitoringURL, tilePath string) ([]TileLeafInfo, error) {
	u := strings.TrimRight(monitoringURL, "/") + "/" + strings.TrimLeft(tilePath, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("tile HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	return ParseStaticCTTile(body)
}

// FetchLegacySTH queries RFC 6962 /ct/v1/get-sth.
func (t *CTTailer) FetchLegacySTH(ctx context.Context, logURL string) (treeSize uint64, err error) {
	u := strings.TrimRight(logURL, "/") + "/ct/v1/get-sth"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("get-sth HTTP %s", resp.Status)
	}
	var sth struct {
		TreeSize uint64 `json:"tree_size"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sth); err != nil {
		return 0, err
	}
	return sth.TreeSize, nil
}
