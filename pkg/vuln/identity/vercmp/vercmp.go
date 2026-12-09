// Package vercmp implements native Go ecosystem-exact version comparators
// for SemVer, OpenSSL letter-patch versions, OpenSSH X.YpZ, Debian/Ubuntu dpkg,
// Red Hat RPM EVR, and Alpine APK. Never performs lexicographical string ordering.
package vercmp

import (
	"strconv"
	"strings"
)

// CompareSemVer compares two semantic versions (ignoring leading 'v').
func CompareSemVer(a, b string) int {
	a = strings.TrimPrefix(strings.TrimSpace(a), "v")
	b = strings.TrimPrefix(strings.TrimSpace(b), "v")
	aCore, aPre, _ := strings.Cut(a, "-")
	if plus := strings.IndexByte(aCore, '+'); plus >= 0 {
		aCore = aCore[:plus]
	}
	if plus := strings.IndexByte(aPre, '+'); plus >= 0 {
		aPre = aPre[:plus]
	}
	bCore, bPre, _ := strings.Cut(b, "-")
	if plus := strings.IndexByte(bCore, '+'); plus >= 0 {
		bCore = bCore[:plus]
	}
	if plus := strings.IndexByte(bPre, '+'); plus >= 0 {
		bPre = bPre[:plus]
	}

	ar, br := aCore, bCore
	for ar != "" || br != "" {
		var aPart, bPart string
		aPart, ar, _ = strings.Cut(ar, ".")
		bPart, br, _ = strings.Cut(br, ".")
		ai, _ := strconv.Atoi(aPart)
		bi, _ := strconv.Atoi(bPart)
		if ai != bi {
			return cmpInt(ai, bi)
		}
	}
	if aPre == "" && bPre == "" {
		return 0
	}
	if aPre == "" {
		return 1
	}
	if bPre == "" {
		return -1
	}
	return compareDottedPre(aPre, bPre)
}

func compareDottedPre(a, b string) int {
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	n := min(len(ap), len(bp))
	for i := 0; i < n; i++ {
		ai, aErr := strconv.Atoi(ap[i])
		bi, bErr := strconv.Atoi(bp[i])
		if aErr == nil && bErr == nil {
			if ai != bi {
				return cmpInt(ai, bi)
			}
		} else if aErr == nil {
			return -1
		} else if bErr == nil {
			return 1
		} else if ap[i] != bp[i] {
			if ap[i] < bp[i] {
				return -1
			}
			return 1
		}
	}
	return cmpInt(len(ap), len(bp))
}

// CompareOpenSSL compares OpenSSL versions including legacy letter-patch chains
// (e.g., 1.0.2a < 1.0.2z < 1.0.2za < 1.1.1 < 3.0.0 < 3.5.0).
func CompareOpenSSL(a, b string) int {
	amaj, amin, apat, alet := parseOpenSSL(a)
	bmaj, bmin, bpat, blet := parseOpenSSL(b)
	if amaj != bmaj {
		return cmpInt(amaj, bmaj)
	}
	if amin != bmin {
		return cmpInt(amin, bmin)
	}
	if apat != bpat {
		return cmpInt(apat, bpat)
	}
	return cmpInt(alet, blet)
}

func parseOpenSSL(v string) (maj, minVal, pat, letterRank int) {
	v = strings.TrimSpace(strings.TrimPrefix(v, "OpenSSL_"))
	// Strip optional suffix like -fips
	if idx := strings.IndexAny(v, "-+"); idx > 0 {
		v = v[:idx]
	}
	cutSep := func(s string) (head, rest string, ok bool) {
		for i := 0; i < len(s); i++ {
			if s[i] == '.' || s[i] == '_' {
				return s[:i], s[i+1:], true
			}
		}
		return s, "", false
	}
	p0, rest, ok := cutSep(v)
	maj, _ = strconv.Atoi(p0)
	if ok {
		p1, rest2, ok2 := cutSep(rest)
		minVal, _ = strconv.Atoi(p1)
		if ok2 {
			p, _, _ := cutSep(rest2)
			i := 0
			for i < len(p) && p[i] >= '0' && p[i] <= '9' {
				i++
			}
			if i > 0 {
				pat, _ = strconv.Atoi(p[:i])
			}
			if i < len(p) {
				letterRank = opensslLetterRank(p[i:])
			}
		}
	}
	return maj, minVal, pat, letterRank
}

func opensslLetterRank(s string) int {
	s = strings.ToLower(s)
	rank := 0
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			break
		}
		rank = rank*26 + int(s[i]-'a'+1)
	}
	return rank
}

// CompareOpenSSH compares OpenSSH versions numerically (X.YpZ) so 10.0p1 > 9.8p1 > 1.9p1.
func CompareOpenSSH(a, b string) int {
	amaj, amin, ap := parseOpenSSH(a)
	bmaj, bmin, bp := parseOpenSSH(b)
	if amaj != bmaj {
		return cmpInt(amaj, bmaj)
	}
	if amin != bmin {
		return cmpInt(amin, bmin)
	}
	return cmpInt(ap, bp)
}

func parseOpenSSH(v string) (maj, minVal, p int) {
	v = strings.TrimSpace(strings.TrimPrefix(v, "OpenSSH_"))
	if idx := strings.IndexByte(v, ' '); idx >= 0 {
		v = v[:idx]
	}
	core, pStr, hasP := strings.Cut(v, "p")
	majStr, minStr, hasDot := strings.Cut(core, ".")
	maj, _ = strconv.Atoi(majStr)
	if hasDot {
		minPart, _, _ := strings.Cut(minStr, ".")
		minVal, _ = strconv.Atoi(minPart)
	}
	if hasP {
		i := 0
		for i < len(pStr) && pStr[i] >= '0' && pStr[i] <= '9' {
			i++
		}
		if i > 0 {
			p, _ = strconv.Atoi(pStr[:i])
		}
	}
	return maj, minVal, p
}

// CompareDpkg implements Debian/Ubuntu dpkg version comparison ([epoch:]upstream[-revision]).
func CompareDpkg(a, b string) int {
	ae, au, ar := splitDpkg(a)
	be, bu, br := splitDpkg(b)
	if ae != be {
		return cmpInt(ae, be)
	}
	if c := dpkgVerrevcmp(au, bu); c != 0 {
		return c
	}
	return dpkgVerrevcmp(ar, br)
}

func splitDpkg(v string) (epoch int, upstream, rev string) {
	v = strings.TrimSpace(v)
	if ep, rest, ok := strings.Cut(v, ":"); ok {
		epoch, _ = strconv.Atoi(ep)
		v = rest
	}
	if idx := strings.LastIndexByte(v, '-'); idx >= 0 {
		return epoch, v[:idx], v[idx+1:]
	}
	return epoch, v, ""
}

func dpkgVerrevcmp(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		firstDiff := 0
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			var ca, cb byte
			if ia < len(a) && !isDigit(a[ia]) {
				ca = a[ia]
				ia++
			}
			if ib < len(b) && !isDigit(b[ib]) {
				cb = b[ib]
				ib++
			}
			if ca != cb {
				return cmpInt(dpkgCharOrder(ca), dpkgCharOrder(cb))
			}
		}
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}
		for ia < len(a) && isDigit(a[ia]) && ib < len(b) && isDigit(b[ib]) {
			if firstDiff == 0 {
				firstDiff = cmpInt(int(a[ia]), int(b[ib]))
			}
			ia++
			ib++
		}
		if ia < len(a) && isDigit(a[ia]) {
			return 1
		}
		if ib < len(b) && isDigit(b[ib]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

func dpkgCharOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c == 0:
		return 0
	case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		return int(c)
	default:
		return int(c) + 256
	}
}

// CompareRPM implements Red Hat/Rocky/Alma RPM EVR comparison ([epoch:]version[-release]).
func CompareRPM(a, b string) int {
	ae, av, ar := splitDpkg(a)
	be, bv, br := splitDpkg(b)
	if ae != be {
		return cmpInt(ae, be)
	}
	if c := rpmvercmp(av, bv); c != 0 {
		return c
	}
	return rpmvercmp(ar, br)
}

func rpmvercmp(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for ia < len(a) && !isAlnum(a[ia]) && a[ia] != '~' && a[ia] != '^' {
			ia++
		}
		for ib < len(b) && !isAlnum(b[ib]) && b[ib] != '~' && b[ib] != '^' {
			ib++
		}
		if (ia < len(a) && a[ia] == '~') || (ib < len(b) && b[ib] == '~') {
			if ia >= len(a) || a[ia] != '~' {
				return 1
			}
			if ib >= len(b) || b[ib] != '~' {
				return -1
			}
			ia++
			ib++
			continue
		}
		if (ia < len(a) && a[ia] == '^') || (ib < len(b) && b[ib] == '^') {
			if ia >= len(a) {
				return -1
			}
			if ib >= len(b) {
				return 1
			}
			if a[ia] != '^' {
				return 1
			}
			if b[ib] != '^' {
				return -1
			}
			ia++
			ib++
			continue
		}
		if ia >= len(a) || ib >= len(b) {
			break
		}

		isNum := isDigit(a[ia])
		sa, sb := ia, ib
		if isNum {
			for ia < len(a) && isDigit(a[ia]) {
				ia++
			}
			for ib < len(b) && isDigit(b[ib]) {
				ib++
			}
		} else {
			for ia < len(a) && isAlpha(a[ia]) {
				ia++
			}
			for ib < len(b) && isAlpha(b[ib]) {
				ib++
			}
		}
		segA, segB := a[sa:ia], b[sb:ib]
		if len(segB) == 0 {
			if isNum {
				return 1
			}
			return -1
		}
		if isNum {
			segA = strings.TrimLeft(segA, "0")
			segB = strings.TrimLeft(segB, "0")
			if len(segA) != len(segB) {
				return cmpInt(len(segA), len(segB))
			}
		}
		if segA != segB {
			if segA < segB {
				return -1
			}
			return 1
		}
	}
	if ia >= len(a) && ib >= len(b) {
		return 0
	}
	if ia >= len(a) {
		return -1
	}
	return 1
}

// CompareAPK implements Alpine Linux APK version comparison (X.Y.Z[_preN]-rN).
func CompareAPK(a, b string) int {
	aVer, aRel, _ := strings.Cut(strings.TrimSpace(a), "-r")
	bVer, bRel, _ := strings.Cut(strings.TrimSpace(b), "-r")
	if c := rpmvercmp(aVer, bVer); c != 0 {
		return c
	}
	ar, _ := strconv.Atoi(aRel)
	br, _ := strconv.Atoi(bRel)
	return cmpInt(ar, br)
}

// Compare dispatches to the ecosystem-appropriate version comparator.
func Compare(ecosystem, a, b string) int {
	switch strings.ToLower(ecosystem) {
	case "openssl":
		return CompareOpenSSL(a, b)
	case "openssh":
		return CompareOpenSSH(a, b)
	case "deb", "debian", "ubuntu", "dpkg":
		return CompareDpkg(a, b)
	case "rpm", "redhat", "rhel", "rocky", "almalinux":
		return CompareRPM(a, b)
	case "apk", "alpine":
		return CompareAPK(a, b)
	default:
		return CompareSemVer(a, b)
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }
func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
