package preflight

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

var removedGODEBUGKeys = map[string]struct{}{
	"asynctimerchan": {},
	"tlsunsafeekm":   {},
	"tlsrsakex":      {},
	"tls3des":        {},
	"tls10server":    {},
	"x509keypairleaf": {},
}

// ScrubRemovedGODEBUG strips Go 1.27+ permanently removed GODEBUG tokens
// (asynctimerchan, tlsunsafeekm, tlsrsakex, tls3des, tls10server, x509keypairleaf)
// from GODEBUG environment entries before child execution so Go 1.27.5 binaries never abort before main().
func ScrubRemovedGODEBUG(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if !strings.HasPrefix(entry, "GODEBUG=") {
			out = append(out, entry)
			continue
		}
		rawVal := strings.TrimPrefix(entry, "GODEBUG=")
		parts := strings.Split(rawVal, ",")
		kept := make([]string, 0, len(parts))
		for _, tok := range parts {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			key := tok
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				key = tok[:eq]
			}
			if _, removed := removedGODEBUGKeys[strings.ToLower(strings.TrimSpace(key))]; removed {
				continue
			}
			kept = append(kept, tok)
		}
		if len(kept) > 0 {
			out = append(out, "GODEBUG="+strings.Join(kept, ","))
		}
	}
	return out
}

// CheckKernelMPTCP evaluates Linux MPTCP sysctls and kernel version against
// CVE-2026-98432 (IPv4 options UAF) and CVE-2026-97524 (mptcp_data_ready lock recursion).
func CheckKernelMPTCP(rel string) (mptcpEnabled bool, addAddr int, patched bool, warnings []string) {
	enabledStr := readProcTrim("/proc/sys/net/mptcp/enabled")
	if enabledStr == "1" {
		mptcpEnabled = true
	}
	addStr := readProcTrim("/proc/sys/net/mptcp/add_addr_accepted")
	if n, err := strconv.Atoi(addStr); err == nil {
		addAddr = n
	}

	patched = isMPTCPKernelPatched(rel)
	if !patched {
		warnings = append(warnings, fmt.Sprintf(
			"Kernel %q not verified patched for CVE-2026-98432 / CVE-2026-97524; drop inbound IPv4 packets carrying IP options (ihl > 5) on scanner hosts and ensure SetMultipathTCP(false) on all sockets",
			rel,
		))
	}
	if mptcpEnabled && addAddr > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"net.mptcp.enabled=1 with add_addr_accepted=%d: recommend setting net.mptcp.enabled=0 and net.mptcp.add_addr_accepted=0 on dedicated qaudit scanners",
			addAddr,
		))
	}
	return mptcpEnabled, addAddr, patched, warnings
}

func isMPTCPKernelPatched(rel string) bool {
	// Patched Linux upstream baselines >= 6.18.70 / 6.19+ or explicit -pve/-patched tags.
	lower := strings.ToLower(rel)
	if strings.Contains(lower, "cve-2026-98432") || strings.Contains(lower, "patched") {
		return true
	}
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 3 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minVal, err2 := strconv.Atoi(parts[1])
	patchIdx := 0
	for patchIdx < len(parts[2]) && parts[2][patchIdx] >= '0' && parts[2][patchIdx] <= '9' {
		patchIdx++
	}
	patchVal, err3 := strconv.Atoi(parts[2][:patchIdx])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if maj > 6 || (maj == 6 && minVal >= 19) {
		return true
	}
	if maj == 6 && minVal == 18 && patchVal >= 70 {
		return true
	}
	return false
}

func readProcTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
