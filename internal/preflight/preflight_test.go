package preflight

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCheckPreflight(t *testing.T) {
	rep := Check()
	if rep.OS == "" {
		t.Fatalf("expected OS to be populated")
	}
	if rep.OS == "linux" && rep.KernelVersion == "" {
		t.Fatalf("expected KernelVersion on linux")
	}
}

func TestScrubRemovedGODEBUGSubprocessAndMPTCP(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"GODEBUG=asynctimerchan=1,tlsrsakex=1,http2debug=1,x509keypairleaf=0",
	}
	scrubbed := ScrubRemovedGODEBUG(in)
	found := ""
	for _, e := range scrubbed {
		if strings.HasPrefix(e, "GODEBUG=") {
			found = e
		}
	}
	if found != "GODEBUG=http2debug=1" {
		t.Fatalf("unexpected scrubbed GODEBUG: %q", found)
	}

	// Subprocess execution test: parent env has Go 1.27 fatal GODEBUG=asynctimerchan=1
	if os.Getenv("QAUDIT_SCRUB_CHILD") == "1" {
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestScrubRemovedGODEBUGSubprocessAndMPTCP")
	cmd.Env = append(ScrubRemovedGODEBUG([]string{"GODEBUG=asynctimerchan=1,tls10server=1,mldsa=1"}), "QAUDIT_SCRUB_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child exited non-zero after scrub: %v\n%s", err, out)
	}

	// Kernel MPTCP check must flag unpatched versions safely
	_, _, patched, warns := CheckKernelMPTCP("6.18.65-rpt-rpi-v8")
	if patched || len(warns) == 0 {
		t.Fatalf("expected unpatched advisory for 6.18.65, got patched=%v warns=%v", patched, warns)
	}
	_, _, patchedNew, _ := CheckKernelMPTCP("6.18.70")
	if !patchedNew {
		t.Fatal("expected 6.18.70 to satisfy MPTCP patch baseline")
	}
}
