package fingerprint

import "crypto/fips140"

// withoutFIPSEnforcement executes non-approved target-inspection primitives (MD5 HASSH,
// legacy transcript hashes) inside crypto/fips140.WithoutEnforcement so strict FIPS 140-3
// hosts can still audit classical/legacy targets while keeping control-plane ops enforced.
func withoutFIPSEnforcement(fn func()) {
	fips140.WithoutEnforcement(fn)
}
