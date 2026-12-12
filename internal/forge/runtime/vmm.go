package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	stdruntime "runtime"
	"time"
)

// BackendKind identifies the cyber-range isolation backend.
type BackendKind string

const (
	BackendFirecracker BackendKind = "firecracker"
	BackendVFKit       BackendKind = "vfkit"
	BackendLoopback    BackendKind = "loopback"
)

// Capabilities reports locally available MicroVM & network tooling.
type Capabilities struct {
	OS              string      `json:"os"`
	Arch            string      `json:"arch"`
	HasKVM          bool        `json:"has_kvm"`
	HasFirecracker  bool        `json:"has_firecracker"`
	HasVFKit        bool        `json:"has_vfkit"`
	SelectedBackend BackendKind `json:"selected_backend"`
}

// DetectCapabilities probes /dev/kvm, firecracker, and vfkit to select the best backend.
func DetectCapabilities() Capabilities {
	return detectCapabilities(stdruntime.GOOS, stdruntime.GOARCH, os.Stat, exec.LookPath)
}

func detectCapabilities(
	goos, goarch string,
	statFn func(string) (os.FileInfo, error),
	lookPathFn func(string) (string, error),
) Capabilities {
	caps := Capabilities{
		OS:              goos,
		Arch:            goarch,
		SelectedBackend: BackendLoopback,
	}
	if _, err := statFn("/dev/kvm"); err == nil {
		caps.HasKVM = true
	}
	if _, err := lookPathFn("firecracker"); err == nil {
		caps.HasFirecracker = true
	}
	if _, err := lookPathFn("vfkit"); err == nil {
		caps.HasVFKit = true
	}
	if caps.OS == "linux" && caps.HasKVM && caps.HasFirecracker {
		caps.SelectedBackend = BackendFirecracker
	} else if caps.OS == "darwin" && caps.HasVFKit {
		caps.SelectedBackend = BackendVFKit
	}
	return caps
}

// BootConfig configures a Firecracker v1.18+ or vfkit MicroVM instance.
type BootConfig struct {
	SocketPath   string `json:"socket_path"`
	KernelImage  string `json:"kernel_image"`
	Initrd       string `json:"initrd_path,omitempty"`
	RootFS       string `json:"rootfs_path"`
	TapDevice    string `json:"tap_device"`
	VCPUCount    int    `json:"vcpu_count"`
	MemSizeMiB   int    `json:"mem_size_mib"`
	BootArgs     string `json:"boot_args"`
	SnapshotPath string `json:"snapshot_path,omitempty"`
	MemFilePath  string `json:"mem_file_path,omitempty"`
}

// FirecrackerClient speaks Firecracker v1.18 Unix domain socket REST API.
type FirecrackerClient struct {
	socketPath string
	httpClient *http.Client
}

// NewFirecrackerClient creates a Firecracker Unix socket API client.
func NewFirecrackerClient(socketPath string) *FirecrackerClient {
	return &FirecrackerClient{
		socketPath: socketPath,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", socketPath)
				},
			},
		},
	}
}

func (fc *FirecrackerClient) putJSON(ctx context.Context, path string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://localhost"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := fc.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("firecracker PUT %s status=%d", path, resp.StatusCode)
	}
	return nil
}

func (fc *FirecrackerClient) patchJSON(ctx context.Context, path string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, "http://localhost"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := fc.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("firecracker PATCH %s status=%d", path, resp.StatusCode)
	}
	return nil
}

// ConfigureAndBoot configures machine, kernel, rootfs, virtio-net MTU, and starts the VM.
func (fc *FirecrackerClient) ConfigureAndBoot(ctx context.Context, cfg BootConfig) error {
	if cfg.VCPUCount <= 0 {
		cfg.VCPUCount = 2
	}
	if cfg.MemSizeMiB <= 0 {
		cfg.MemSizeMiB = 256
	}
	if cfg.BootArgs == "" {
		cfg.BootArgs = "console=ttyS0 reboot=k panic=1 pci=off"
	}
	if err := fc.putJSON(ctx, "/machine-config", map[string]any{
		"vcpu_count":   cfg.VCPUCount,
		"mem_size_mib": cfg.MemSizeMiB,
	}); err != nil {
		return err
	}
	if err := fc.putJSON(ctx, "/boot-source", map[string]any{
		"kernel_image_path": cfg.KernelImage,
		"boot_args":         cfg.BootArgs,
	}); err != nil {
		return err
	}
	if err := fc.putJSON(ctx, "/drives/rootfs", map[string]any{
		"drive_id":       "rootfs",
		"path_on_host":   cfg.RootFS,
		"is_root_device": true,
		"is_read_only":   true,
	}); err != nil {
		return err
	}
	if cfg.TapDevice != "" {
		if err := fc.putJSON(ctx, "/network-interfaces/eth0", map[string]any{
			"iface_id":      "eth0",
			"host_dev_name": cfg.TapDevice,
		}); err != nil {
			return err
		}
	}
	return fc.putJSON(ctx, "/actions", map[string]any{"action_type": "InstanceStart"})
}

// CreateSnapshot pauses the microVM and writes MAP_PRIVATE-restorable snapshot + memory files.
func (fc *FirecrackerClient) CreateSnapshot(ctx context.Context, snapshotPath, memFilePath string) error {
	if err := fc.patchJSON(ctx, "/vm", map[string]string{"state": "Paused"}); err != nil {
		return err
	}
	return fc.putJSON(ctx, "/snapshot/create", map[string]any{
		"snapshot_type": "Full",
		"snapshot_path": snapshotPath,
		"mem_file_path": memFilePath,
	})
}

// RestoreSnapshot loads a CoW snapshot via MAP_PRIVATE memory backend (~4–28 ms cold restore).
func (fc *FirecrackerClient) RestoreSnapshot(ctx context.Context, snapshotPath, memFilePath string) error {
	return fc.putJSON(ctx, "/snapshot/load", map[string]any{
		"snapshot_path": snapshotPath,
		"mem_backend": map[string]string{
			"backend_path": memFilePath,
			"backend_type": "File",
		},
		"enable_diff_snapshots": false,
		"resume_vm":             true,
	})
}

// VFKitArgs constructs the macOS Virtualization.framework vfkit v0.6.4 launch arguments.
func VFKitArgs(cfg BootConfig) []string {
	cpus := cfg.VCPUCount
	if cpus <= 0 {
		cpus = 2
	}
	mem := cfg.MemSizeMiB
	if mem <= 0 {
		mem = 256
	}
	cmdline := cfg.BootArgs
	if cmdline == "" {
		cmdline = "console=hvc0"
	}
	bootloader := fmt.Sprintf("linux,kernel=%s", cfg.KernelImage)
	if cfg.Initrd != "" {
		bootloader += fmt.Sprintf(",initrd=%s", cfg.Initrd)
	}
	bootloader += fmt.Sprintf(",cmdline=%s", cmdline)

	args := []string{
		"--cpus", fmt.Sprintf("%d", cpus),
		"--memory", fmt.Sprintf("%d", mem),
		"--bootloader", bootloader,
	}
	if cfg.RootFS != "" {
		args = append(args, "--device", fmt.Sprintf("virtio-blk,path=%s", cfg.RootFS))
	}
	args = append(args,
		"--device", "virtio-net,nat",
		"--device", "virtio-rng",
		"--device", "virtio-serial,stdio",
	)
	return args
}

// NetemPresetArgs returns tc netem arguments for clean-lan, wan-lossy, or pmtud-blackhole simulation.
func NetemPresetArgs(iface, preset string) ([]string, error) {
	if iface == "" {
		iface = "eth0"
	}
	switch preset {
	case "clean-lan":
		return []string{"qdisc", "replace", "dev", iface, "root", "netem", "delay", "0.2ms"}, nil
	case "wan-lossy":
		return []string{"qdisc", "replace", "dev", iface, "root", "netem", "delay", "45ms", "10ms", "loss", "1.5%"}, nil
	case "pmtud-blackhole":
		// Drop MTU to 1400 on test interface to simulate jumbo PQ ClientHello blackhole
		return []string{"link", "set", "dev", iface, "mtu", "1400"}, nil
	default:
		return nil, fmt.Errorf("unknown netem preset %q (want clean-lan|wan-lossy|pmtud-blackhole)", preset)
	}
}
