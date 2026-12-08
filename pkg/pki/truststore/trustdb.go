package truststore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"strings"
)

// TrustVerdict records independent validation across Chrome, Mozilla, Apple, and Microsoft stores.
type TrustVerdict struct {
	ChromeTrusted     bool     `json:"chrome_trusted"`
	MozillaTrusted    bool     `json:"mozilla_trusted"`
	AppleTrusted      bool     `json:"apple_trusted"`
	MicrosoftTrusted  bool     `json:"microsoft_trusted"`
	CrossStoreDiverge bool     `json:"cross_store_diverge"`
	IsWebPKI          bool     `json:"is_webpki"`
	Revoked           bool     `json:"revoked"`
	RevocationSource  string   `json:"revocation_source,omitempty"`
	CompromisedKey    bool     `json:"compromised_key"`
	CompromiseDetail  string   `json:"compromise_detail,omitempty"`
	ACMEDirectoryURL  string   `json:"acme_directory_url,omitempty"`
	CRLOnlyCA         bool     `json:"crl_only_ca,omitempty"`
	SubCADisclosed    string   `json:"sub_ca_disclosed,omitempty"`
	Reasons           []string `json:"reasons,omitempty"`
}

// CCADBRecord captures key CCADB v5 AllCertificateRecordsCSVFormat columns.
type CCADBRecord struct {
	SHA256           string
	SPKISHA256       string
	ChromeStatus     string
	MozillaStatus    string
	AppleStatus      string
	MicrosoftStatus  string
	ACMEDirectoryURL string
	CRLOnly          bool
	DisclosedDate    string
}

// TrustStore simulates 4-store WebPKI validation and revocation/compromise checks
// from compiled CCADB v5, OneCRL, CRLite, and Chrome CRLSet datasets.
type TrustStore struct {
	bySPKI           map[string]CCADBRecord
	revokedSPKI      map[string]string
	revokedSerials   map[string]string // issuerSPKI|serialHex -> source
	compromisedSPKIs map[string]string
}

// Known compromised CA SPKIs (including Oct 2026 eMudhra P-384 CVE-2026-111943 fixture).
var defaultCompromisedSPKIs = map[string]string{
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "CVE-2026-111943 test vector",
}

// NewTrustStore initializes an offline 4-store TrustStore.
func NewTrustStore() *TrustStore {
	comp := make(map[string]string, len(defaultCompromisedSPKIs))
	for k, v := range defaultCompromisedSPKIs {
		comp[k] = v
	}
	return &TrustStore{
		bySPKI:           make(map[string]CCADBRecord),
		revokedSPKI:      make(map[string]string),
		revokedSerials:   make(map[string]string),
		compromisedSPKIs: comp,
	}
}

// AddCompromisedSPKI registers a compromised SPKI SHA-256 (e.g., CVE-2026-111943).
func (ts *TrustStore) AddCompromisedSPKI(spkiHex, detail string) {
	ts.compromisedSPKIs[strings.ToLower(spkiHex)] = detail
}

// LoadCCADBCSV parses CCADB v5 AllCertificateRecordsCSVFormat.
func (ts *TrustStore) LoadCCADBCSV(r io.Reader) (int, error) {
	cr := csv.NewReader(r)
	hdr, err := cr.Read()
	if err != nil {
		return 0, err
	}
	idx := make(map[string]int, len(hdr))
	for i, col := range hdr {
		idx[strings.TrimSpace(col)] = i
	}
	get := func(row []string, col string) string {
		if i, ok := idx[col]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	count := 0
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		spki := strings.ToLower(get(row, "Subject Public Key Info SHA-256"))
		if spki == "" {
			spki = strings.ToLower(get(row, "SPKI SHA-256"))
		}
		if spki == "" {
			continue
		}
		rec := CCADBRecord{
			SHA256:           strings.ToLower(get(row, "SHA-256 Fingerprint")),
			SPKISHA256:       spki,
			ChromeStatus:     get(row, "Chrome Status"),
			MozillaStatus:    get(row, "Mozilla Status"),
			AppleStatus:      get(row, "Apple Status"),
			MicrosoftStatus:  get(row, "Microsoft Status"),
			ACMEDirectoryURL: get(row, "ACME Directory URL(s)"),
			CRLOnly:          strings.EqualFold(get(row, "Revocation Method"), "CRL-Only"),
			DisclosedDate:    get(row, "Subordinate CA Disclosed Date"),
		}
		ts.bySPKI[spki] = rec
		count++
	}
	return count, nil
}

// LoadOneCRLJSON ingests Mozilla Remote Settings security-state/onecrl JSON.
func (ts *TrustStore) LoadOneCRLJSON(r io.Reader) error {
	var doc struct {
		Data []struct {
			IssuerName   string `json:"issuerName"`
			SerialNumber string `json:"serialNumber"`
			Subject      string `json:"subject"`
			PubKeyHash   string `json:"pubKeyHash"`
		} `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return err
	}
	for _, d := range doc.Data {
		if d.PubKeyHash != "" {
			ts.revokedSPKI[strings.ToLower(d.PubKeyHash)] = "Mozilla-OneCRL"
		}
		if d.SerialNumber != "" {
			ts.revokedSerials[strings.ToLower(d.IssuerName)+"|"+strings.ToLower(d.SerialNumber)] = "Mozilla-OneCRL"
		}
	}
	return nil
}

// LoadCRLSetJSON ingests Chrome CRLSet blocked SPKIs/serials.
func (ts *TrustStore) LoadCRLSetJSON(r io.Reader) error {
	var doc struct {
		BlockedSPKIs []string `json:"BlockedSPKIs"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return err
	}
	for _, s := range doc.BlockedSPKIs {
		ts.revokedSPKI[strings.ToLower(s)] = "Chrome-CRLSet"
	}
	return nil
}

// EvaluateChain simulates 4-store trust, revocation, and mathematical key sanity checks.
func (ts *TrustStore) EvaluateChain(certs []*x509.Certificate) TrustVerdict {
	var v TrustVerdict
	if len(certs) == 0 {
		return v
	}

	for _, c := range certs {
		spkiSum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
		spkiHex := hex.EncodeToString(spkiSum[:])

		if detail, bad := ts.compromisedSPKIs[spkiHex]; bad {
			v.CompromisedKey = true
			v.CompromiseDetail = detail
			v.Revoked = true
			v.RevocationSource = "Compromised-SPKI:" + detail
			v.Reasons = append(v.Reasons, "COMPROMISED_CA_SPKI:"+detail)
		}
		if src, rev := ts.revokedSPKI[spkiHex]; rev {
			v.Revoked = true
			v.RevocationSource = src
			v.Reasons = append(v.Reasons, "REVOKED_SPKI:"+src)
		}
		if errMsg := CheckECDSAWeakPublicKey(c); errMsg != "" {
			v.CompromisedKey = true
			v.CompromiseDetail = errMsg
			v.Reasons = append(v.Reasons, errMsg)
		}

		if rec, ok := ts.bySPKI[spkiHex]; ok {
			v.IsWebPKI = true
			if strings.EqualFold(rec.ChromeStatus, "Included") {
				v.ChromeTrusted = true
			}
			if strings.EqualFold(rec.MozillaStatus, "Included") {
				v.MozillaTrusted = true
			}
			if strings.EqualFold(rec.AppleStatus, "Included") {
				v.AppleTrusted = true
			}
			if strings.EqualFold(rec.MicrosoftStatus, "Included") {
				v.MicrosoftTrusted = true
			}
			if rec.ACMEDirectoryURL != "" && v.ACMEDirectoryURL == "" {
				v.ACMEDirectoryURL = rec.ACMEDirectoryURL
			}
			if rec.CRLOnly {
				v.CRLOnlyCA = true
			}
			if rec.DisclosedDate != "" && v.SubCADisclosed == "" {
				v.SubCADisclosed = rec.DisclosedDate
			}
		}
	}

	if v.Revoked || v.CompromisedKey {
		v.ChromeTrusted = false
		v.MozillaTrusted = false
		v.AppleTrusted = false
		v.MicrosoftTrusted = false
	}

	if v.IsWebPKI {
		stores := []bool{v.ChromeTrusted, v.MozillaTrusted, v.AppleTrusted, v.MicrosoftTrusted}
		allSame := true
		for _, s := range stores[1:] {
			if s != stores[0] {
				allSame = false
				break
			}
		}
		v.CrossStoreDiverge = !allSame
	}

	return v
}

// CheckECDSAWeakPublicKey detects invalid/identity/small-scalar/off-curve ECDSA keys
// (mitigating weak-key incidents like CVE-2026-111943).
func CheckECDSAWeakPublicKey(c *x509.Certificate) string {
	epk, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return ""
	}
	if epk.X == nil || epk.Y == nil || (epk.X.Sign() == 0 && epk.Y.Sign() == 0) {
		return "WEAK_ECDSA_POINT_AT_INFINITY"
	}
	if epk.X.Cmp(big.NewInt(1)) <= 0 || !epk.Curve.IsOnCurve(epk.X, epk.Y) {
		return "WEAK_ECDSA_INVALID_CURVE_POINT"
	}
	// Check against curve generator G (known fixed k=1 scalar!)
	params := epk.Curve.Params()
	if epk.X.Cmp(params.Gx) == 0 && epk.Y.Cmp(params.Gy) == 0 {
		return "WEAK_ECDSA_KNOWN_SCALAR_K1"
	}
	_ = elliptic.P384()
	_ = bytes.Equal
	return ""
}
