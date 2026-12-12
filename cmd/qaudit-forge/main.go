package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime/pprof"
	"strings"
	"syscall"
	"time"

	"github.com/gofastercloud/qaudit/internal/forge/oracle"
	"github.com/gofastercloud/qaudit/internal/forge/personas"
	fcruntime "github.com/gofastercloud/qaudit/internal/forge/runtime"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	switch sub {
	case "serve":
		runServe(os.Args[2:])
	case "verify":
		runVerify(os.Args[2:])
	case "boot":
		runBoot(os.Args[2:])
	case "snapshot":
		runSnapshot(os.Args[2:])
	case "restore":
		runRestore(os.Args[2:])
	case "netem":
		runNetem(os.Args[2:])
	case "caps":
		b, _ := json.MarshalIndent(fcruntime.DetectCapabilities(), "", "  ")
		fmt.Println(string(b))
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `qaudit-forge: Automated verification harness for server TLS, SSH, QUIC, and PQC configurations
Commands:
  serve    Launch loopback/IP_FREEBIND multi-persona range + signed manifest.truth.json
  verify   Boot synthetic + delta range, scan all personas with qaudit engine, verify 100% recall & 0% FP
  boot     Boot a Firecracker v1.18 (Linux KVM) or vfkit (macOS) microVM from kernel + rootfs
  snapshot Create MAP_PRIVATE-restorable snapshot via Firecracker Unix socket
  restore  Restore CoW Firecracker microVM snapshot
  netem    Print/apply tc netem profile (clean-lan | wan-lossy | pmtud-blackhole)
  caps     Show detected host KVM/Firecracker/vfkit capabilities`)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	bindIP := fs.String("bind", "127.0.0.1", "Bind IP address")
	manifestOut := fs.String("manifest", "build/manifest.truth.json", "Path to write signed truth manifest")
	perfBank := fs.Int("perf-bank", 8, "Number of perf-bank personas (.10..)")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	core, err := personas.StartCorePersonas(ctx, *bindIP, *perfBank)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start core personas failed: %v\n", err)
		os.Exit(1)
	}
	defer core.Close()

	delta, err := personas.StartDeltaPersonas(ctx, *bindIP)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start delta personas failed: %v\n", err)
		os.Exit(1)
	}
	defer delta.Close()

	allSpecs := make([]oracle.PersonaSpec, 0, len(core.Bound)+len(delta.Bound))
	for _, b := range core.Bound {
		allSpecs = append(allSpecs, b.Spec)
	}
	for _, b := range delta.Bound {
		allSpecs = append(allSpecs, b.Spec)
	}
	manifest, _, err := oracle.SignManifest("2026.12.0-delta", allSpecs, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sign manifest failed: %v\n", err)
		os.Exit(1)
	}

	raw, _ := json.MarshalIndent(manifest, "", "  ")
	if *manifestOut != "" {
		_ = os.WriteFile(*manifestOut, raw, 0o600)
	}
	fmt.Println(string(raw))
	fmt.Fprintf(os.Stderr, "qaudit-forge serving %d personas (%d core + %d delta) on %s (backend=%s). Ctrl-C to stop.\n",
		len(allSpecs), len(core.Bound), len(delta.Bound), *bindIP, fcruntime.DetectCapabilities().SelectedBackend)

	<-ctx.Done()
}

func runVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	bindIP := fs.String("bind", "127.0.0.1", "Bind IP address")
	perfBank := fs.Int("perf-bank", 4, "Number of perf-bank personas")
	pgoOut := fs.String("pgo-out", "", "Optional path to write CPU profile (default.pgo)")
	jsonOut := fs.Bool("json", false, "Emit full JSON EvalReport")
	_ = fs.Parse(args)

	if *pgoOut != "" {
		f, err := os.Create(*pgoOut)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create pgo file failed: %v\n", err)
			os.Exit(1)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "start CPU profile failed: %v\n", err)
			os.Exit(1)
		}
		defer func() {
			pprof.StopCPUProfile()
			_ = f.Close()
		}()
	}

	ctx := context.Background()
	core, err := personas.StartCorePersonas(ctx, *bindIP, *perfBank)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start core personas failed: %v\n", err)
		os.Exit(1)
	}
	defer core.Close()

	delta, err := personas.StartDeltaPersonas(ctx, *bindIP)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start delta personas failed: %v\n", err)
		os.Exit(1)
	}
	defer delta.Close()

	var allBound []personas.BoundPersona
	allBound = append(allBound, core.Bound...)
	allBound = append(allBound, delta.Bound...)

	specs := make([]oracle.PersonaSpec, len(allBound))
	for i, b := range allBound {
		specs[i] = b.Spec
	}
	manifest, _, err := oracle.SignManifest("2026.12.0-delta", specs, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sign manifest: %v\n", err)
		os.Exit(1)
	}

	// Build a minimal wire-only VulnCorrelator adapter around wire_probes.go EvaluateWireConfirmedCVEs
	sc, err := engine.NewScanner(engine.Config{
		Timeout:         1500 * time.Millisecond,
		Offline:         true,
		SkipFingerprint: true,
		Concurrency:     16,
		VulnCorrelator:  wireOnlyCorrelator{},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewScanner failed: %v\n", err)
		os.Exit(1)
	}
	defer sc.Close()

	resultsByName := make(map[string]model.ScanResult, len(allBound))
	for _, bp := range allBound {
		res := sc.ScanTarget(ctx, bp.Target)
		resultsByName[bp.Spec.Name] = res
	}

	rep := oracle.EvaluateRecallAndFP(manifest, resultsByName)

	// Assert safety invariants from Delta personas 67 & 68
	if delta.SSHUserAuthSeen.Load() {
		rep.Failures = append(rep.Failures, "delta-ssh-extinfo received unexpected SSH_MSG_SERVICE_REQUEST")
		rep.Passed = false
	}
	if !delta.ProxyV2HeaderSeen.Load() {
		rep.Failures = append(rep.Failures, "delta-proxyv2-aia did not observe outbound PROXY v2 header")
		rep.Passed = false
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("Forge Verification: personas=%d matched=%d/%d recall=%.1f%% fp=%.1f%% sig_valid=%v passed=%v\n",
			rep.PersonaCount, rep.MatchedChecks, rep.ExpectedChecks, rep.RecallPct, rep.FalsePositivePct, rep.SignatureValid, rep.Passed)
		for _, fail := range rep.Failures {
			fmt.Printf("  FAIL: %s\n", fail)
		}
	}
	if !rep.Passed {
		os.Exit(1)
	}
}

type wireOnlyCorrelator struct{}

func (wireOnlyCorrelator) CorrelateResult(_ netip.Addr, _ uint16, _ string, tx *model.ProtocolTranscript, _ *model.FingerprintResult) ([]model.VulnFinding, string, error) {
	return vulnengine.EvaluateWireConfirmedCVEs(tx), "", nil
}

func runBoot(args []string) {
	fs := flag.NewFlagSet("boot", flag.ExitOnError)
	sock := fs.String("sock", "/tmp/qaudit-forge.sock", "Firecracker API Unix socket")
	kernel := fs.String("kernel", "test/forge/vmlinux", "Kernel image path")
	initrd := fs.String("initrd", "", "Optional initrd/initramfs image path")
	rootfs := fs.String("rootfs", "test/forge/rootfs.ext4", "RootFS ext4 image path")
	tap := fs.String("tap", "tap-forge0", "TAP interface name")
	cpus := fs.Int("cpus", 2, "Number of vCPUs")
	memory := fs.Int("memory", 256, "Memory size in MiB")
	bootArgs := fs.String("boot-args", "", "Optional kernel command line")
	execVM := fs.Bool("exec", false, "Execute vfkit directly when vfkit backend is active")
	_ = fs.Parse(args)

	cfg := fcruntime.BootConfig{
		SocketPath:  *sock,
		KernelImage: *kernel,
		Initrd:      *initrd,
		RootFS:      *rootfs,
		TapDevice:   *tap,
		VCPUCount:   *cpus,
		MemSizeMiB:  *memory,
		BootArgs:    *bootArgs,
	}

	caps := fcruntime.DetectCapabilities()
	if caps.SelectedBackend != fcruntime.BackendFirecracker {
		if caps.SelectedBackend == fcruntime.BackendVFKit {
			vfArgs := fcruntime.VFKitArgs(cfg)
			if *execVM {
				ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
				defer stop()
				cmd := exec.CommandContext(ctx, "vfkit", vfArgs...)
				cmd.Stdin = os.Stdin
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
				if err := cmd.Run(); err != nil && ctx.Err() == nil {
					fmt.Fprintf(os.Stderr, "vfkit failed: %v\n", err)
					os.Exit(1)
				}
				return
			}
			fmt.Printf("Host backend %s active (KVM=%v firecracker=%v): use 'qaudit-forge serve' or 'qaudit-forge verify'\n",
				caps.SelectedBackend, caps.HasKVM, caps.HasFirecracker)
			fmt.Println("vfkit args:", strings.Join(vfArgs, " "))
			return
		}
		fmt.Printf("Host backend %s active (KVM=%v firecracker=%v): use 'qaudit-forge serve' or 'qaudit-forge verify'\n",
			caps.SelectedBackend, caps.HasKVM, caps.HasFirecracker)
		return
	}
	fc := fcruntime.NewFirecrackerClient(*sock)
	if err := fc.ConfigureAndBoot(context.Background(), cfg); err != nil {
		fmt.Fprintf(os.Stderr, "boot failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Firecracker microVM booted via", *sock)
}

func runSnapshot(args []string) {
	fs := flag.NewFlagSet("snapshot", flag.ExitOnError)
	sock := fs.String("sock", "/tmp/qaudit-forge.sock", "Firecracker API socket")
	snap := fs.String("snap", "/tmp/forge.snap", "Snapshot file")
	mem := fs.String("mem", "/tmp/forge.mem", "Memory file")
	_ = fs.Parse(args)

	fc := fcruntime.NewFirecrackerClient(*sock)
	if err := fc.CreateSnapshot(context.Background(), *snap, *mem); err != nil {
		fmt.Fprintf(os.Stderr, "snapshot failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Created CoW snapshot:", *snap, *mem)
}

func runRestore(args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	sock := fs.String("sock", "/tmp/qaudit-forge.sock", "Firecracker API socket")
	snap := fs.String("snap", "/tmp/forge.snap", "Snapshot file")
	mem := fs.String("mem", "/tmp/forge.mem", "Memory file")
	_ = fs.Parse(args)

	fc := fcruntime.NewFirecrackerClient(*sock)
	if err := fc.RestoreSnapshot(context.Background(), *snap, *mem); err != nil {
		fmt.Fprintf(os.Stderr, "restore failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Restored MAP_PRIVATE CoW snapshot:", *snap)
}

func runNetem(args []string) {
	fs := flag.NewFlagSet("netem", flag.ExitOnError)
	iface := fs.String("iface", "eth0", "Interface name")
	preset := fs.String("preset", "clean-lan", "Preset: clean-lan | wan-lossy | pmtud-blackhole")
	_ = fs.Parse(args)

	cmdArgs, err := fcruntime.NetemPresetArgs(*iface, *preset)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *preset == "pmtud-blackhole" {
		fmt.Println("ip", strings.Join(cmdArgs, " "))
	} else {
		fmt.Println("tc", strings.Join(cmdArgs, " "))
	}
}
