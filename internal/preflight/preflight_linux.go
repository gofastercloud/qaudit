//go:build linux

package preflight

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func checkPlatform() Report {
	rep := Report{OS: "linux"}

	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		rel := unix.ByteSliceToString(uts.Release[:])
		rep.KernelVersion = rel
		rep.IOUringSupported = kernelAtLeast(rel, 5, 11)
	}

	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err == nil {
		rep.RLimitNoFile = rl.Cur
		rep.RLimitNoFileOK = rl.Cur >= MinRecommendedNoFile
	}
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &rl); err == nil {
		rep.RLimitMemlock = rl.Cur
	}

	rep.CapNetRaw = hasCapNetRaw()
	rep.IPLocalPortRange = readTrim("/proc/sys/net/ipv4/ip_local_port_range")
	rep.TCPTwReuse = readTrim("/proc/sys/net/ipv4/tcp_tw_reuse")
	rep.RMemMax = readTrim("/proc/sys/net/core/rmem_max")
	rep.NFTablesRawNoTrack = hasNFTRawNoTrack()

	if !rep.RLimitNoFileOK {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("RLIMIT_NOFILE=%d (< %d recommended for high concurrency)", rep.RLimitNoFile, MinRecommendedNoFile))
	}
	if !rep.CapNetRaw {
		rep.Warnings = append(rep.Warnings, "CAP_NET_RAW absent: AF_XDP Tier-0 discovery disabled (falling back to unprivileged sockets)")
	}
	if !rep.IOUringSupported {
		rep.Warnings = append(rep.Warnings, "Linux kernel < 5.11: io_uring send batching disabled (falling back to net.Conn.Write)")
	}
	if !rep.NFTablesRawNoTrack {
		rep.Warnings = append(rep.Warnings, "nftables priority -300 raw notrack rule not detected; conntrack table may fill under high PPS")
	}

	var mptcpWarns []string
	rep.MPTCPEnabled, rep.MPTCPAddAddrCount, rep.KernelMPTCPPAtched, mptcpWarns = CheckKernelMPTCP(rep.KernelVersion)
	rep.Warnings = append(rep.Warnings, mptcpWarns...)

	return rep
}

func kernelAtLeast(rel string, wantMajor, wantMinor int) bool {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minPart := strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' })
	// Take leading digits of minor
	idx := 0
	for idx < len(parts[1]) && parts[1][idx] >= '0' && parts[1][idx] <= '9' {
		idx++
	}
	minPart = parts[1][:idx]
	minVal, err2 := strconv.Atoi(minPart)
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > wantMajor || (maj == wantMajor && minVal >= wantMinor)
}

func hasCapNetRaw() bool {
	if os.Geteuid() == 0 {
		return true
	}
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			val, err := strconv.ParseUint(hexStr, 16, 64)
			if err != nil {
				return false
			}
			const capNetRawBit = 13
			return (val & (1 << capNetRawBit)) != 0
		}
	}
	return false
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\t", " "))
}

func hasNFTRawNoTrack() bool {
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return false
	}
	out, err := exec.Command(nftPath, "list", "ruleset").Output()
	if err != nil {
		return false
	}
	s := string(out)
	return strings.Contains(s, "notrack") && (strings.Contains(s, "-300") || strings.Contains(s, "raw"))
}
