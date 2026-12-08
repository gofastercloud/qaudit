package engine

import (
	"fmt"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/vuln/compiler"
	"github.com/gofastercloud/qaudit/pkg/vuln/identity"
	"github.com/gofastercloud/qaudit/pkg/vuln/identity/vercmp"
)

// ClassifyMatch applies the 3-Tier Evidence & Backport Suppression VEX model
// (FR-VULN-03) to a candidate QDB range match for coord.
func ClassifyMatch(coord identity.ComponentCoord, rng compiler.RangeEntry, minVer, maxVer, fixedAdv string, cveID string) (matched bool, tier model.EvidenceTier, confidence float64, vexState, vexJust, vexDetail string, suppressed bool) {
	flags := rng.Flags

	// 1. Check feature-gated rules first (e.g., CVE-2025-15467 CMS AEAD on HTTPS 443; CVE-2025-26465 SSH client VerifyHostKeyDNS on sshd)
	if (flags&compiler.FlagFeatureCMS) != 0 && coord.ServiceRole == "tls-server" {
		if versionInRange(coord.Ecosystem, coord.Version, minVer, maxVer, flags) {
			return true, model.Tier2DFeatureGated, 0.78, "in_triage", "code_not_reachable",
				"Affects S/MIME CMS_decrypt(), not standard TLS 1.3 handshakes.", false
		}
		return false, 0, 0, "", "", "", false
	}
	if (flags&compiler.FlagFeatureClientOnly) != 0 && coord.ServiceRole == "ssh-server" {
		if versionInRange(coord.Ecosystem, coord.Version, minVer, maxVer, flags) {
			return true, model.Tier2DFeatureGated, 0.80, "in_triage", "code_not_reachable",
				"Affects SSH clients (VerifyHostKeyDNS), not sshd servers.", false
		}
		return false, 0, 0, "", "", "", false
	}

	// 2. Check environment precondition mismatch (e.g., CVE-2026-123158 requires musl libc without PAM)
	if (flags & compiler.FlagRequiresMusl) != 0 {
		if !versionInRange(coord.Ecosystem, coord.Version, minVer, maxVer, flags) &&
			!versionInRange("openssh", coord.Version, minVer, maxVer, flags) {
			return false, 0, 0, "", "", "", false
		}
		if coord.LibcHint == "glibc" || ((flags&compiler.FlagNoPAM) != 0 && coord.HasPAMHint) {
			return true, model.Tier2CEnvMismatch, 0.92, "not_affected", "requires_environment",
				fmt.Sprintf("Requires musl-without-PAM environment; banner proves %s/%s.", coord.Distro, coord.LibcHint), true
		}
		if coord.LibcHint == "musl" {
			return true, model.Tier2ADistroVuln, 0.91, "exploitable", "",
				fmt.Sprintf("Alpine/musl target %s matches vulnerable range.", coord.RawBanner), false
		}
		return true, model.Tier3UpstreamInferred, 0.65, "in_triage", "",
			"Upstream version matches; libc/PAM runtime unknown.", false
	}

	// 3. Check distro-qualified package revision vs upstream
	if coord.Distro != "" && coord.DistroPkgVer != "" {
		// First check if upstream version is within CVE range
		upEco := coord.Ecosystem
		if upEco == "deb" || upEco == "rpm" || upEco == "apk" {
			if coord.Product == "openssh" {
				upEco = "openssh"
			} else if coord.Product == "openssl" {
				upEco = "openssl"
			}
		}
		if !versionInRange(upEco, coord.Version, minVer, maxVer, flags) {
			return false, 0, 0, "", "", "", false
		}
		// If a distro fixed advisory version exists for this distro, compare exact package revision
		if fixedAdv != "" {
			cmp := vercmp.Compare(coord.Ecosystem, coord.DistroPkgVer, fixedAdv)
			if cmp >= 0 {
				return true, model.Tier2BBackportPatched, 0.94, "resolved_with_pedigree", "",
					fmt.Sprintf("Distro revision %s >= fixed %s (backport patched).", coord.DistroPkgVer, fixedAdv), true
			}
			return true, model.Tier2ADistroVuln, 0.90, "exploitable", "",
				fmt.Sprintf("Distro revision %s < fixed %s.", coord.DistroPkgVer, fixedAdv), false
		}
	}

	// 4. Upstream-only fallback -> Tier3UpstreamInferred (never falsely marked CONFIRMED!)
	if !versionInRange(coord.Ecosystem, coord.Version, minVer, maxVer, flags) {
		return false, 0, 0, "", "", "", false
	}
	return true, model.Tier3UpstreamInferred, 0.60, "in_triage", "",
		fmt.Sprintf("Upstream version %s matched without distro backport suffix; verify distro patch pedigree.", coord.Version), false
}

func versionInRange(ecosystem, ver, minVer, maxVer string, flags uint32) bool {
	if ver == "" {
		return maxVer == "*" || minVer == "*"
	}
	if minVer != "" && minVer != "*" {
		c := vercmp.Compare(ecosystem, ver, minVer)
		if (flags & compiler.FlagMinInclusive) != 0 {
			if c < 0 {
				return false
			}
		} else if c <= 0 {
			return false
		}
	}
	if maxVer != "" && maxVer != "*" {
		c := vercmp.Compare(ecosystem, ver, maxVer)
		if (flags & compiler.FlagMaxInclusive) != 0 {
			if c > 0 {
				return false
			}
		} else if c >= 0 {
			return false
		}
	}
	return true
}
