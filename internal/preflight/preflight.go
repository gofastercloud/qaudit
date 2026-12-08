// Package preflight inspects Linux kernel capabilities, resource limits,
// sysctl tuning, and nftables raw notrack configuration prior to high-speed scans.
package preflight

// Report summarizes host readiness for high-speed scanning.
type Report struct {
	OS                string   `json:"os"`
	KernelVersion     string   `json:"kernel_version,omitempty"`
	IOUringSupported  bool     `json:"io_uring_supported"`
	CapNetRaw         bool     `json:"cap_net_raw"`
	RLimitNoFile      uint64   `json:"rlimit_nofile"`
	RLimitNoFileOK    bool     `json:"rlimit_nofile_ok"`
	RLimitMemlock     uint64   `json:"rlimit_memlock"`
	IPLocalPortRange  string   `json:"ip_local_port_range,omitempty"`
	TCPTwReuse        string   `json:"tcp_tw_reuse,omitempty"`
	RMemMax            string   `json:"rmem_max,omitempty"`
	NFTablesRawNoTrack bool     `json:"nftables_raw_notrack"`
	MPTCPEnabled       bool     `json:"mptcp_enabled"`
	MPTCPAddAddrCount  int      `json:"mptcp_add_addr_accepted,omitempty"`
	KernelMPTCPPAtched bool     `json:"kernel_mptcp_patched"`
	Warnings           []string `json:"warnings,omitempty"`
}

const MinRecommendedNoFile = 1048576

// Check inspects the local environment and returns a preflight Report.
func Check() Report {
	return checkPlatform()
}
