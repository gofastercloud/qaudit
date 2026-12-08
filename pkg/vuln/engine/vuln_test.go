package engine

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy/sla"
	"github.com/gofastercloud/qaudit/pkg/vuln/compiler"
	"github.com/gofastercloud/qaudit/pkg/vuln/identity"
)

func buildPhase7FixtureQDB(t testing.TB, buildTime time.Time) []byte {
	t.Helper()
	rules := []compiler.BuildInputRule{
		// CVE-2024-6387 (regreSSHion): OpenSSH [8.5p1, 9.8p1) + Ubuntu fixed 1:9.6p1-3ubuntu13.3
		{
			Ecosystem:  "openssh",
			Vendor:     "openbsd",
			Product:    "openssh",
			MinVersion: "8.5p1",
			MaxVersion: "9.8p1",
			Flags:      compiler.FlagMinInclusive | compiler.FlagSSVCActive | compiler.FlagSSVCAuto | compiler.FlagSSVCTotal,
			CVEID:      "CVE-2024-6387",
			CVSSv3:     8.1,
			EPSSScore:  0.85,
			EPSSPct:    0.99,
			CWEs:       []string{"CWE-362"},
			Aliases:    []string{"USN-6859-1"},
			SourceName: "OSV.dev",
			SourceURL:  "https://osv.dev/vulnerability/USN-6859-1",
		},
		{
			Ecosystem:    "deb",
			Vendor:       "openbsd",
			Product:      "openssh",
			MinVersion:   "8.5p1",
			MaxVersion:   "9.8p1",
			FixedVersion: "1:9.6p1-3ubuntu13.3",
			DistroHint:   "ubuntu",
			Flags:        compiler.FlagMinInclusive,
			CVEID:        "CVE-2024-6387",
			CVSSv3:       8.1,
			EPSSScore:    0.85,
			EPSSPct:      0.99,
			CWEs:         []string{"CWE-362"},
			Aliases:      []string{"USN-6859-1"},
			SourceName:   "OSV.dev",
			SourceURL:    "https://osv.dev/vulnerability/USN-6859-1",
		},
		// Legacy OpenSSH 1.x CVE (must NOT match OpenSSH_10.0p1!)
		{
			Ecosystem:  "openssh",
			Vendor:     "openbsd",
			Product:    "openssh",
			MinVersion: "1.0",
			MaxVersion: "1.9p1",
			Flags:      compiler.FlagMinInclusive | compiler.FlagMaxInclusive,
			CVEID:      "CVE-2001-0144",
			CVSSv3:     9.8,
		},
		// CVE-2026-123158 (CISA KEV, OpenSSH < 10.6p2 musl without PAM)
		{
			Ecosystem:  "openssh",
			Vendor:     "openbsd",
			Product:    "openssh",
			MinVersion: "9.0p1",
			MaxVersion: "10.6p2",
			Flags:      compiler.FlagMinInclusive | compiler.FlagIsKEV | compiler.FlagForensicHold | compiler.FlagSSVCActive | compiler.FlagSSVCAuto | compiler.FlagSSVCTotal | compiler.FlagRequiresMusl | compiler.FlagNoPAM,
			CVEID:      "CVE-2026-123158",
			CVSSv4:     9.3,
			EPSSScore:  0.65,
			EPSSPct:    0.98,
			CWEs:       []string{"CWE-287"},
			KEV: &model.KEVMetadata{
				CatalogVersion:             "2026.11.09",
				DateAdded:                  "2026-11-09",
				DueDate:                    "2026-11-12",
				RequiredAction:             "Upgrade OpenSSH to >= 10.6p2",
				KnownRansomwareCampaignUse: "Known",
				ForensicTriageRequired:     true,
			},
		},
		// CVE-2025-15467 (OpenSSL 3.0-3.6 CMS AEAD IV overflow; non-TLS-handshake surface)
		{
			Ecosystem:  "openssl",
			Vendor:     "openssl",
			Product:    "openssl",
			MinVersion: "3.0.0",
			MaxVersion: "3.6.0",
			Flags:      compiler.FlagMinInclusive | compiler.FlagMaxInclusive | compiler.FlagFeatureCMS,
			CVEID:      "CVE-2025-15467",
			CVSSv3:     7.5,
			EPSSScore:  0.12,
			EPSSPct:    0.95,
			CWEs:       []string{"CWE-787"},
		},
	}

	raw, err := compiler.CompileQDB(buildTime, "2026.12.09", "v2026.06.15", "2026-12-09", rules)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPhase7BackportEnvFeatureGatingAndSLAs(t *testing.T) {
	raw := buildPhase7FixtureQDB(t, time.Now().UTC())
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := compiler.SignQDB(raw, priv)
	if !compiler.VerifyQDBSignature(raw, sig, pub) {
		t.Fatalf("Ed25519 QDB signature verification failed")
	}

	m, err := NewMatcherFromQDBBytes(raw)
	if err != nil {
		t.Fatal(err)
	}

	pubIP := netip.MustParseAddr("203.0.113.10")
	privIP := netip.MustParseAddr("10.20.1.5")

	// 1. Ubuntu 9.6p1 backport patched -> CVE-2024-6387 Tier2BBackportPatched + CVE-2026-123158 Tier2CEnvMismatch
	resUbuntu, _, err := m.CorrelateResult(pubIP, 22, "", &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.16"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	byCVE := make(map[string]model.VulnFinding)
	for _, vf := range resUbuntu {
		byCVE[vf.CVEID] = vf
	}
	if byCVE["CVE-2024-6387"].Tier != model.Tier2BBackportPatched || byCVE["CVE-2024-6387"].VEXState != "resolved_with_pedigree" {
		t.Fatalf("expected CVE-2024-6387 Tier2BBackportPatched, got %+v", byCVE["CVE-2024-6387"])
	}
	if byCVE["CVE-2026-123158"].Tier != model.Tier2CEnvMismatch || byCVE["CVE-2026-123158"].VEXState != "not_affected" {
		t.Fatalf("expected CVE-2026-123158 Tier2CEnvMismatch on glibc Ubuntu, got %+v", byCVE["CVE-2026-123158"])
	}

	// 2. Bare OpenSSH_9.6p1 -> Tier3UpstreamInferred (in_triage)
	resBare, _, _ := m.CorrelateResult(pubIP, 22, "", &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_9.6p1"},
	}, nil)
	foundBare := false
	for _, vf := range resBare {
		if vf.CVEID == "CVE-2024-6387" {
			foundBare = true
			if vf.Tier != model.Tier3UpstreamInferred || vf.VEXState != "in_triage" {
				t.Fatalf("expected Tier3UpstreamInferred for bare 9.6p1, got %+v", vf)
			}
		}
	}
	if !foundBare {
		t.Fatalf("expected CVE-2024-6387 match for bare 9.6p1")
	}

	// 3. OpenSSH_10.0p1 MUST NOT match 1.x CVE-2001-0144
	res10, _, _ := m.CorrelateResult(pubIP, 22, "", &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_10.0p1"},
	}, nil)
	for _, vf := range res10 {
		if vf.CVEID == "CVE-2001-0144" {
			t.Fatalf("OpenSSH_10.0p1 falsely matched 1.x CVE-2001-0144")
		}
	}

	// 4. Alpine musl OpenSSH_10.5p1 on public IP vs RFC1918 private IP -> BOD 26-04 & ASD ISM-2185
	resAlpinePub, _, _ := m.CorrelateResult(pubIP, 22, "", &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_10.5p1 Alpine"},
	}, nil)
	var kevPub model.VulnFinding
	for _, vf := range resAlpinePub {
		if vf.CVEID == "CVE-2026-123158" {
			kevPub = vf
		}
	}
	if kevPub.Tier != model.Tier2ADistroVuln || kevPub.VEXState != "exploitable" {
		t.Fatalf("expected Alpine musl CVE-2026-123158 Tier2ADistroVuln, got %+v", kevPub)
	}
	if !strings.Contains(kevPub.VEXDetail, sla.ForensicHoldBanner) {
		t.Fatalf("expected BOD 26-04 forensic hold banner in VEXDetail: %q", kevPub.VEXDetail)
	}
	var hasBOD, hasISM4h bool
	for _, s := range kevPub.ApplicableSLAs {
		if s.Framework == "CISA-BOD-26-04" && s.PermanentFixWindow == 72*time.Hour && s.ForensicHoldPrePatch {
			hasBOD = true
		}
		if s.Framework == "ASD-ISM-2026-12" && s.ControlID == "ISM-2185" && s.MitigationWindow == 4*time.Hour && s.PermanentFixWindow == 24*time.Hour {
			hasISM4h = true
		}
	}
	if !hasBOD || !hasISM4h {
		t.Fatalf("expected both BOD 26-04 (72h + forensic) and ASD ISM-2185 (4h/24h) on public IP: %+v", kevPub.ApplicableSLAs)
	}

	resAlpinePriv, _, _ := m.CorrelateResult(privIP, 22, "", &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_10.5p1 Alpine"},
	}, nil)
	for _, vf := range resAlpinePriv {
		if vf.CVEID == "CVE-2026-123158" {
			for _, s := range vf.ApplicableSLAs {
				if s.Framework == "CISA-BOD-26-04" {
					t.Fatalf("RFC1918 IP should not trigger public BOD 26-04 72h clock")
				}
				if s.Framework == "ASD-ISM-2026-12" && (s.MitigationWindow != 24*time.Hour || s.PermanentFixWindow != 48*time.Hour) {
					t.Fatalf("expected RFC1918 ASD ISM 24h/48h, got %+v", s)
				}
			}
		}
	}

	// 5. OpenSSL 3.5.0 on HTTPS 443 -> CVE-2025-15467 Tier2DFeatureGated + EPSS >= 0.10 HighExploitProb
	resTLS, _, _ := m.CorrelateResult(pubIP, 443, "api.example.com", &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{NegotiatedVersion: "TLS 1.3"},
	}, &model.FingerprintResult{
		Attribution: &model.LibraryAttribution{Product: "OpenSSL", VersionRange: "3.5.0"},
	})
	var cmsF model.VulnFinding
	for _, vf := range resTLS {
		if vf.CVEID == "CVE-2025-15467" {
			cmsF = vf
		}
	}
	if cmsF.Tier != model.Tier2DFeatureGated || cmsF.VEXJustification != "code_not_reachable" || !cmsF.HighExploitProb {
		t.Fatalf("expected CVE-2025-15467 Tier2DFeatureGated + HighExploitProb, got %+v", cmsF)
	}

	// 6. Tier-1 Wire Confirmed Terrapin + CycloneDX VEX + OpenVEX + SARIF serialization
	resTerrapin, _, _ := m.CorrelateResult(pubIP, 22, "", &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_9.5", Terrapin: model.TerrapinVulnerable},
	}, nil)
	if len(resTerrapin) == 0 || resTerrapin[0].Tier != model.Tier1WireConfirmed {
		t.Fatalf("expected Tier1WireConfirmed Terrapin, got %+v", resTerrapin)
	}

	sr := model.ScanResult{
		Target:          model.Target{IP: "203.0.113.10", Port: 22},
		Vulnerabilities: resAlpinePub,
	}
	var cbomBuf, vexBuf, sarifBuf bytes.Buffer
	if err := model.WriteCycloneDX(&cbomBuf, "1.0.0", sr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cbomBuf.String(), FIRSTEPSSAttribution) || !strings.Contains(cbomBuf.String(), "qaudit:kev:forensicTriage") {
		t.Fatalf("missing EPSS attribution or KEV VEX properties in CBOM")
	}
	if err := model.WriteOpenVEX(&vexBuf, sr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(vexBuf.String(), `"status": "affected"`) {
		t.Fatalf("unexpected OpenVEX output: %s", vexBuf.String())
	}
	if err := model.WriteSARIF(&sarifBuf, "1.0.0", sr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sarifBuf.String(), `"security-severity": "9.3"`) {
		t.Fatalf("expected SARIF security-severity >= 9.1 for KEV")
	}

	// 7. Stale DB (>48h) warning check
	staleRaw := buildPhase7FixtureQDB(t, time.Now().UTC().Add(-72*time.Hour))
	staleM, _ := NewMatcherFromQDBBytes(staleRaw)
	if staleM.StaleWarning() == "" {
		t.Fatalf("expected stale-DB warning for >48h vulndb.qdb")
	}
}

func BenchmarkVulnCorrelateSingleHost(b *testing.B) {
	raw := buildPhase7FixtureQDB(b, time.Now().UTC())
	m, err := NewMatcherFromQDBBytes(raw)
	if err != nil {
		b.Fatal(err)
	}
	coord := identity.ComponentCoord{
		Ecosystem:    "deb",
		Vendor:       "openbsd",
		Product:      "openssh",
		Version:      "9.6p1",
		Distro:       "ubuntu",
		DistroPkgVer: "1:9.6p1-3ubuntu13.16",
		LibcHint:     "glibc",
		HasPAMHint:   true,
		ServiceRole:  "ssh-server",
		RawBanner:    "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.16",
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res := m.lookupCoordUncached(coord)
		runtime.KeepAlive(res)
	}
}

func BenchmarkVulnCorrelateMemoHit(b *testing.B) {
	raw := buildPhase7FixtureQDB(b, time.Now().UTC())
	m, err := NewMatcherFromQDBBytes(raw)
	if err != nil {
		b.Fatal(err)
	}
	coord := identity.ComponentCoord{
		Product:     "openssh",
		ServiceRole: "ssh-server",
		RawBanner:   "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.16",
	}
	_ = m.LookupCoordMemoized(coord)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res := m.LookupCoordMemoized(coord)
		runtime.KeepAlive(res)
	}
}

func FuzzDistroBannerParser(f *testing.F) {
	f.Add("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.16")
	f.Add("SSH-2.0-OpenSSH_10.5p1 Alpine")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = identity.ParseSSHBanner(s)
	})
}

func FuzzQDBReader(f *testing.F) {
	f.Add([]byte("QAUDVDB1corrupt"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = compiler.OpenQDBBytes(data)
	})
}
