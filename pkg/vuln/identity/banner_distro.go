// Package identity resolves passive protocol banners, TLS/SSH fingerprints,
// IKEv2 Vendor IDs, and X.509 factory metadata into canonical CPE 2.3 and PURL coordinates.
package identity

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/knqyf263/go-cpe/common"
	"github.com/knqyf263/go-cpe/naming"
	"github.com/package-url/packageurl-go"
)

// ComponentCoord represents a normalized software or appliance identity extracted
// from passive network observations.
type ComponentCoord struct {
	Ecosystem    string // "openssh", "openssl", "deb", "rpm", "apk", "appliance"
	Vendor       string
	Product      string
	Version      string
	CPE          string
	PURL         string
	Distro       string // "ubuntu", "debian", "rhel", "alpine"
	DistroPkgVer string // e.g., "1:9.6p1-3ubuntu13.16"
	LibcHint     string // "glibc" | "musl" | ""
	HasPAMHint   bool
	ServiceRole  string // "tls-server", "ssh-server", "ikev2-gateway"
	RawBanner    string
}

var (
	reOpenSSH  = regexp.MustCompile(`OpenSSH_([0-9]+\.[0-9]+(?:p[0-9]+)?)`)
	reDropbear = regexp.MustCompile(`dropbear_([0-9]+\.[0-9]+)`)
	reOpenSSL  = regexp.MustCompile(`OpenSSL[/ _]([0-9]+\.[0-9]+\.[0-9]+[a-z]*)`)
)

// ExtractCoordinates extracts CPE 2.3 and distro-qualified PURL coordinates
// from passive protocol transcripts and fingerprints.
func ExtractCoordinates(tx *model.ProtocolTranscript, fp *model.FingerprintResult) []ComponentCoord {
	var coords []ComponentCoord
	if tx != nil && tx.SSH != nil {
		if c, ok := ParseSSHBanner(tx.SSH.Banner); ok {
			coords = append(coords, c)
		}
	}
	if fp != nil && fp.Attribution != nil {
		p := strings.ToLower(fp.Attribution.Product)
		switch {
		case strings.Contains(p, "openssl"):
			ver := extractFirstMatch(reOpenSSL, fp.Attribution.VersionRange)
			if ver == "" {
				ver = normalizeRangeSeed(fp.Attribution.VersionRange)
			}
			cpeStr := buildCPE("a", "openssl", "openssl", ver)
			coords = append(coords, ComponentCoord{
				Ecosystem:   "openssl",
				Vendor:      "openssl",
				Product:     "openssl",
				Version:     ver,
				CPE:         cpeStr,
				ServiceRole: "tls-server",
				RawBanner:   fp.Attribution.Product + " " + fp.Attribution.VersionRange,
			})
		case strings.Contains(p, "openssh") && (tx == nil || tx.SSH == nil || tx.SSH.Banner == ""):
			ver := normalizeRangeSeed(fp.Attribution.VersionRange)
			coords = append(coords, ComponentCoord{
				Ecosystem:   "openssh",
				Vendor:      "openbsd",
				Product:     "openssh",
				Version:     ver,
				CPE:         buildCPE("a", "openbsd", "openssh", ver),
				ServiceRole: "ssh-server",
				RawBanner:   fp.Attribution.Product + " " + fp.Attribution.VersionRange,
			})
		}
	}
	if tx != nil {
		coords = append(coords, ExtractApplianceCoords(tx)...)
	}
	return coords
}

// ParseSSHBanner parses an SSH identification string (including Debian/Ubuntu/RHEL/Alpine
// vendor suffixes) into upstream CPE 2.3 and distro-qualified PURL coordinates.
// Exported for FuzzDistroBannerParser.
func ParseSSHBanner(banner string) (ComponentCoord, bool) {
	b := strings.TrimSpace(banner)
	if !strings.HasPrefix(b, "SSH-") {
		return ComponentCoord{}, false
	}

	if m := reOpenSSH.FindStringSubmatch(b); len(m) == 2 {
		upVer := m[1]
		c := ComponentCoord{
			Ecosystem:   "openssh",
			Vendor:      "openbsd",
			Product:     "openssh",
			Version:     upVer,
			CPE:         buildCPE("a", "openbsd", "openssh", upVer),
			ServiceRole: "ssh-server",
			RawBanner:   b,
		}

		// Parse optional distro suffix after space, e.g. "Ubuntu-3ubuntu13.16" or "Debian-5+deb12u3"
		if _, suffix, ok := strings.Cut(b, " "); ok {
			suffix = strings.TrimSpace(suffix)
			switch {
			case strings.Contains(suffix, "Ubuntu-"):
				_, after, _ := strings.Cut(suffix, "Ubuntu-")
				if fields := strings.Fields(after); len(fields) > 0 {
					c.Distro = "ubuntu"
					c.Ecosystem = "deb"
					c.DistroPkgVer = fmt.Sprintf("1:%s-%s", upVer, fields[0])
					c.LibcHint = "glibc"
					c.HasPAMHint = true
					c.PURL = packageurl.NewPackageURL(packageurl.TypeDebian, "ubuntu", "openssh", c.DistroPkgVer, nil, "").ToString()
				}
			case strings.Contains(suffix, "Debian-"):
				_, after, _ := strings.Cut(suffix, "Debian-")
				if fields := strings.Fields(after); len(fields) > 0 {
					c.Distro = "debian"
					c.Ecosystem = "deb"
					c.DistroPkgVer = fmt.Sprintf("1:%s-%s", upVer, fields[0])
					c.LibcHint = "glibc"
					c.HasPAMHint = true
					c.PURL = packageurl.NewPackageURL(packageurl.TypeDebian, "debian", "openssh", c.DistroPkgVer, nil, "").ToString()
				}
			case strings.Contains(strings.ToLower(suffix), "alpine"):
				c.Distro = "alpine"
				c.Ecosystem = "apk"
				c.DistroPkgVer = strings.TrimSuffix(upVer, "p1") + "-r0"
				c.LibcHint = "musl"
				c.HasPAMHint = false
				c.PURL = packageurl.NewPackageURL("apk", "alpine", "openssh", c.DistroPkgVer, nil, "").ToString()
			case strings.Contains(suffix, ".el"):
				if fields := strings.Fields(suffix); len(fields) > 0 {
					c.Distro = "rhel"
					c.Ecosystem = "rpm"
					c.DistroPkgVer = upVer + "-" + fields[0]
					c.LibcHint = "glibc"
					c.HasPAMHint = true
					c.PURL = packageurl.NewPackageURL(packageurl.TypeRPM, "redhat", "openssh", c.DistroPkgVer, nil, "").ToString()
				}
			}
		}
		return c, true
	}

	if m := reDropbear.FindStringSubmatch(b); len(m) == 2 {
		ver := m[1]
		return ComponentCoord{
			Ecosystem:   "semver",
			Vendor:      "dropbear_ssh_project",
			Product:     "dropbear_ssh",
			Version:     ver,
			CPE:         buildCPE("a", "dropbear_ssh_project", "dropbear_ssh", ver),
			ServiceRole: "ssh-server",
			RawBanner:   b,
		}, true
	}

	return ComponentCoord{}, false
}

func buildCPE(part, vendor, product, version string) string {
	wfn := common.NewWellFormedName()
	_ = wfn.Set("part", part)
	_ = wfn.Set("vendor", sanitizeCPEField(vendor))
	_ = wfn.Set("product", sanitizeCPEField(product))
	if version != "" {
		_ = wfn.Set("version", sanitizeCPEField(version))
	}
	return naming.BindToFS(wfn)
}

func sanitizeCPEField(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "_")
	return s
}

func extractFirstMatch(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func normalizeRangeSeed(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, "+")
	if idx := strings.IndexByte(s, '-'); idx > 0 {
		s = s[:idx]
	}
	return s
}
