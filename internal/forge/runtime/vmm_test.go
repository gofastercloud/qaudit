package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	stdruntime "runtime"
	"slices"
	"strings"
	"testing"
)

func TestDetectCapabilitiesSelection(t *testing.T) {
	errMissing := errors.New("not found")
	okStat := func(string) (os.FileInfo, error) { return nil, nil }
	noStat := func(string) (os.FileInfo, error) { return nil, errMissing }

	tests := []struct {
		name     string
		goos     string
		goarch   string
		hasKVM   bool
		binaries []string
		want     BackendKind
	}{
		{
			name:     "linux with kvm and firecracker selects firecracker",
			goos:     "linux",
			goarch:   "amd64",
			hasKVM:   true,
			binaries: []string{"firecracker"},
			want:     BackendFirecracker,
		},
		{
			name:     "linux without kvm falls back to loopback",
			goos:     "linux",
			goarch:   "arm64",
			hasKVM:   false,
			binaries: []string{"firecracker"},
			want:     BackendLoopback,
		},
		{
			name:     "darwin arm64 with vfkit selects vfkit",
			goos:     "darwin",
			goarch:   "arm64",
			hasKVM:   false,
			binaries: []string{"vfkit"},
			want:     BackendVFKit,
		},
		{
			name:     "darwin arm64 without vfkit falls back to loopback",
			goos:     "darwin",
			goarch:   "arm64",
			hasKVM:   false,
			binaries: nil,
			want:     BackendLoopback,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			statFn := noStat
			if tc.hasKVM {
				statFn = okStat
			}
			lookPathFn := func(bin string) (string, error) {
				if slices.Contains(tc.binaries, bin) {
					return "/usr/local/bin/" + bin, nil
				}
				return "", errMissing
			}
			caps := detectCapabilities(tc.goos, tc.goarch, statFn, lookPathFn)
			if caps.SelectedBackend != tc.want {
				t.Fatalf("SelectedBackend = %q, want %q (caps=%+v)", caps.SelectedBackend, tc.want, caps)
			}
		})
	}
}

func TestDetectCapabilitiesHost(t *testing.T) {
	caps := DetectCapabilities()
	if caps.OS != stdruntime.GOOS {
		t.Fatalf("OS = %q, want %q", caps.OS, stdruntime.GOOS)
	}
	if caps.Arch != stdruntime.GOARCH {
		t.Fatalf("Arch = %q, want %q", caps.Arch, stdruntime.GOARCH)
	}
	switch caps.SelectedBackend {
	case BackendFirecracker, BackendVFKit, BackendLoopback:
	default:
		t.Fatalf("unexpected SelectedBackend %q", caps.SelectedBackend)
	}
}

func TestVFKitArgsDefaultsAndOverrides(t *testing.T) {
	gotDefault := VFKitArgs(BootConfig{
		KernelImage: "test/forge/vmlinux",
		RootFS:      "test/forge/rootfs.ext4",
	})
	wantDefault := []string{
		"--cpus", "2",
		"--memory", "256",
		"--bootloader", "linux,kernel=test/forge/vmlinux,cmdline=console=hvc0",
		"--device", "virtio-blk,path=test/forge/rootfs.ext4",
		"--device", "virtio-net,nat",
		"--device", "virtio-rng",
		"--device", "virtio-serial,stdio",
	}
	if !reflect.DeepEqual(gotDefault, wantDefault) {
		t.Fatalf("default VFKitArgs = %#v, want %#v", gotDefault, wantDefault)
	}

	gotCustom := VFKitArgs(BootConfig{
		KernelImage: "/tmp/Image",
		Initrd:      "/tmp/initramfs-virt",
		VCPUCount:   4,
		MemSizeMiB:  512,
		BootArgs:    "console=hvc0 root=/dev/vda rw",
	})
	wantCustom := []string{
		"--cpus", "4",
		"--memory", "512",
		"--bootloader", "linux,kernel=/tmp/Image,initrd=/tmp/initramfs-virt,cmdline=console=hvc0 root=/dev/vda rw",
		"--device", "virtio-net,nat",
		"--device", "virtio-rng",
		"--device", "virtio-serial,stdio",
	}
	if !reflect.DeepEqual(gotCustom, wantCustom) {
		t.Fatalf("custom VFKitArgs = %#v, want %#v", gotCustom, wantCustom)
	}
}

func TestNetemPresetArgs(t *testing.T) {
	args, err := NetemPresetArgs("", "clean-lan")
	if err != nil {
		t.Fatalf("clean-lan error: %v", err)
	}
	if !slices.Contains(args, "eth0") {
		t.Fatalf("expected default eth0 in %v", args)
	}

	if _, err := NetemPresetArgs("tap0", "wan-lossy"); err != nil {
		t.Fatalf("wan-lossy error: %v", err)
	}
	if _, err := NetemPresetArgs("tap0", "pmtud-blackhole"); err != nil {
		t.Fatalf("pmtud-blackhole error: %v", err)
	}
	if _, err := NetemPresetArgs("tap0", "invalid-preset"); err == nil {
		t.Fatal("expected error for unknown netem preset")
	}
}

func TestFirecrackerClientUnixSocketLifecycle(t *testing.T) {
	// Keep Unix socket path short for macOS 104-byte sun_path limit.
	sockPath := fmt.Sprintf("/tmp/qaudit-fc-%d.sock", os.Getpid())
	_ = os.Remove(sockPath)
	t.Cleanup(func() { _ = os.Remove(sockPath) })

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var calls []string
	var failNext bool
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, r.Method+" "+r.URL.Path)
			if failNext {
				failNext = false
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	fc := NewFirecrackerClient(sockPath)
	ctx := context.Background()

	err = fc.ConfigureAndBoot(ctx, BootConfig{
		SocketPath:  sockPath,
		KernelImage: "/tmp/vmlinux",
		RootFS:      "/tmp/rootfs.ext4",
		TapDevice:   "tap0",
	})
	if err != nil {
		t.Fatalf("ConfigureAndBoot failed: %v", err)
	}

	if err := fc.CreateSnapshot(ctx, "/tmp/vm.snap", "/tmp/vm.mem"); err != nil {
		t.Fatalf("CreateSnapshot failed: %v", err)
	}
	if err := fc.RestoreSnapshot(ctx, "/tmp/vm.snap", "/tmp/vm.mem"); err != nil {
		t.Fatalf("RestoreSnapshot failed: %v", err)
	}

	wantCalls := []string{
		"PUT /machine-config",
		"PUT /boot-source",
		"PUT /drives/rootfs",
		"PUT /network-interfaces/eth0",
		"PUT /actions",
		"PATCH /vm",
		"PUT /snapshot/create",
		"PUT /snapshot/load",
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("API calls = %v, want %v", calls, wantCalls)
	}

	failNext = true
	err = fc.RestoreSnapshot(ctx, "/tmp/vm.snap", "/tmp/vm.mem")
	if err == nil || !strings.Contains(err.Error(), "status=400") {
		t.Fatalf("expected status=400 error, got %v", err)
	}
}
