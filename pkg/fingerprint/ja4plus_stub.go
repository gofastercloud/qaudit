//go:build !ja4plus_noncommercial

package fingerprint

import "github.com/gofastercloud/qaudit/pkg/model"

// JA4PlusEnabled is false in default Apache-2.0 builds to comply with FoxIO License 1.1.
const JA4PlusEnabled = false

// ComputeJA4Plus is a no-op stub in default Apache-2.0 builds.
// Build with `-tags ja4plus_noncommercial` for non-commercial FoxIO JA4+ evaluation.
func ComputeJA4Plus(_ *model.ProtocolTranscript) map[string]string {
	return nil
}
