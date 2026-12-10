package tlsraw

import (
	"context"
	"crypto/rand"
	"slices"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
)

// EnumerateCipherSuites performs O(K) batch-rejection cipher suite enumeration,
// sending at most MaxCipherBatchSize (64) cipher suites per ClientHello.
// Each accepted suite is recorded and removed from the active batch until the
// server rejects the remaining batch, enumerating K supported suites in O(K) flights.
// ClientHello framing uses a pooled 16 KiB slab from pkg/iobuf.
func (p *Prober) EnumerateCipherSuites(
	ctx context.Context,
	addr, startTLSProto, sni string,
	version uint16,
	candidates []uint16,
) ([]uint16, int, error) {
	if len(candidates) == 0 {
		return nil, 0, nil
	}
	if version == 0 {
		version = VersionTLS12
	}

	var supported []uint16
	seen := make(map[uint16]bool)
	flights := 0

	for start := 0; start < len(candidates); start += MaxCipherBatchSize {
		end := min(start+MaxCipherBatchSize, len(candidates))
		batch := make([]uint16, end-start)
		copy(batch, candidates[start:end])

		for len(batch) > 0 {
			if ctx.Err() != nil {
				return supported, flights, ctx.Err()
			}
			tpl := buildEnumTemplate(version, batch)
			resp, _, err := p.probeTemplate16K(ctx, addr, startTLSProto, sni, tpl, func(k *iobuf.KeySlot) []byte {
				return k.X25519Pub[:]
			})
			flights++
			if err != nil || resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
				break
			}
			sel := resp.CipherSuite
			if !seen[sel] {
				seen[sel] = true
				supported = append(supported, sel)
			}
			idx := slices.Index(batch, sel)
			if idx < 0 {
				// Server picked a suite outside the offered batch; avoid spinning.
				break
			}
			batch = append(batch[:idx], batch[idx+1:]...)
		}
	}

	return supported, flights, nil
}

// CheckCipherPreference1Flight performs a 1-flight server cipher preference check.
// Given a suite preferredA selected in an earlier handshake/batch and another
// supported suite alternateB, it sends a single ClientHello with reversed order
// [alternateB, preferredA]. If the server still selects preferredA, it enforces
// server cipher preference.
func (p *Prober) CheckCipherPreference1Flight(
	ctx context.Context,
	addr, startTLSProto, sni string,
	version uint16,
	preferredA, alternateB uint16,
) (bool, int, error) {
	if preferredA == 0 || alternateB == 0 || preferredA == alternateB {
		return false, 0, nil
	}
	if version == 0 {
		version = VersionTLS12
	}
	tpl := buildEnumTemplate(version, []uint16{alternateB, preferredA})
	resp, _, err := p.probeTemplate16K(ctx, addr, startTLSProto, sni, tpl, func(k *iobuf.KeySlot) []byte {
		return k.X25519Pub[:]
	})
	if err != nil || resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
		return false, 1, err
	}
	return resp.CipherSuite == preferredA, 1, nil
}

// DetectPQCMTUDrop deterministically evaluates QAUDIT-PQC-MTU-001: a small (~350 B)
// classical ClientHello succeeds, whilst a multi-segment PQC ClientHello (~1450 B or
// ~1850 B) is dropped or times out without a TLS alert.
func DetectPQCMTUDrop(
	probe350BOK, probe1450BOK, probe1850BOK bool,
	resp1450 *ServerResponse, err1450 error,
	resp1850 *ServerResponse, err1850 error,
) bool {
	if !probe350BOK {
		return false
	}
	if probe1450BOK && probe1850BOK {
		return false
	}
	dropped1450 := !probe1450BOK && err1450 != nil && (resp1450 == nil || !resp1450.AlertReceived)
	dropped1850 := !probe1850BOK && err1850 != nil && (resp1850 == nil || !resp1850.AlertReceived)
	return dropped1450 || dropped1850
}

func buildEnumTemplate(version uint16, suites []uint16) *ClientHelloTemplate {
	isTLS13 := version == VersionTLS13
	return BuildTemplate(TemplateConfig{
		Name:              "cipher_enum",
		MaxVersion:        version,
		CipherSuites:      suites,
		SupportedVersions: []uint16{version},
		SupportedGroups:   []uint16{GroupX25519, GroupSecp256r1, GroupSecp384r1, GroupFFDHE2048},
		SignatureSchemes:  defaultSigSchemes,
		IncludeRenegInfo:  !isTLS13,
		IncludeEMS:        !isTLS13,
		IncludePSKModes:   isTLS13,
		IncludeKeyShare:   isTLS13,
		KeyShareGroup:     GroupX25519,
		KeyShareSize:      32,
	})
}

func (p *Prober) probeTemplate16K(
	ctx context.Context,
	addr, startTLSProto, sni string,
	tpl *ClientHelloTemplate,
	shareFn func(*iobuf.KeySlot) []byte,
) (*ServerResponse, bool, error) {
	conn, stlsOK, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	slab := p.opts.Slabs.Get16K()
	defer slab.Release(false)

	var random [32]byte
	_, _ = rand.Read(random[:])

	var keyShare []byte
	if tpl.HasKeyShare {
		if p.opts.KeyRing != nil {
			keyShare = shareFn(p.opts.KeyRing.Next())
		} else {
			keyShare = make([]byte, tpl.KeyShareSize)
			_, _ = rand.Read(keyShare)
		}
	}

	n, err := tpl.PatchClientHello(slab.Bytes(), random, sni, keyShare)
	if err != nil {
		return nil, stlsOK, err
	}

	deadline := time.Now().Add(p.opts.Timeout)
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(slab.Slice(n)); err != nil {
		return nil, stlsOK, err
	}

	resp, err := ReadServerHandshake(conn, deadline)
	return resp, stlsOK, err
}
