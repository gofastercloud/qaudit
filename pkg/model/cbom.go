package model

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// IPInfoAttribution is the mandatory CC-BY-SA 4.0 attribution notice when IPinfo data is used.
const IPInfoAttribution = "IP address data powered by IPinfo (https://ipinfo.io)"

// FIRSTEPSSAttribution is the mandatory FIRST.org notice when EPSS scores are emitted.
const FIRSTEPSSAttribution = "Exploitability data includes EPSS scores by FIRST.org — see https://www.first.org/epss"

// BuildCycloneDX converts one or more ScanResults into a strict CycloneDX v1.7.2 CBOM.
func BuildCycloneDX(toolVersion string, results ...ScanResult) *cdx.BOM {
	if toolVersion == "" {
		toolVersion = "0.1.0-dev"
	}
	bom := cdx.NewBOM()
	bom.SpecVersion = cdx.SpecVersion1_7
	bom.Version = 1

	metaProps := make([]cdx.Property, 0, 2)
	bom.Metadata = &cdx.Metadata{
		Timestamp: deterministicBOMTimestamp(results),
		Tools: &cdx.ToolsChoice{
			Components: &[]cdx.Component{
				{
					Type:    cdx.ComponentTypeApplication,
					Author:  "gofastercloud",
					Name:    "qaudit",
					Version: toolVersion,
				},
			},
		},
	}

	var comps []cdx.Component
	seenRefs := make(map[string]struct{})
	addComponent := func(c cdx.Component) {
		if _, exists := seenRefs[c.BOMRef]; exists {
			return
		}
		seenRefs[c.BOMRef] = struct{}{}
		comps = append(comps, c)
	}

	var deps []cdx.Dependency
	seenDepRefs := make(map[string]int)
	addDep := func(ref string, dependsOn []string, provides []string) {
		if ref == "" || (len(dependsOn) == 0 && len(provides) == 0) {
			return
		}
		if idx, exists := seenDepRefs[ref]; exists {
			if len(dependsOn) > 0 {
				var merged []string
				if deps[idx].Dependencies != nil {
					merged = append(merged, *deps[idx].Dependencies...)
				}
				for _, d := range dependsOn {
					if !slices.Contains(merged, d) {
						merged = append(merged, d)
					}
				}
				deps[idx].Dependencies = &merged
			}
			if len(provides) > 0 {
				var merged []string
				if deps[idx].Provides != nil {
					merged = append(merged, *deps[idx].Provides...)
				}
				for _, p := range provides {
					if !slices.Contains(merged, p) {
						merged = append(merged, p)
					}
				}
				deps[idx].Provides = &merged
			}
			return
		}
		d := cdx.Dependency{Ref: ref}
		if len(dependsOn) > 0 {
			cp := append([]string(nil), dependsOn...)
			d.Dependencies = &cp
		}
		if len(provides) > 0 {
			cp := append([]string(nil), provides...)
			d.Provides = &cp
		}
		seenDepRefs[ref] = len(deps)
		deps = append(deps, d)
	}

	ipInfoSeen := false
	var batchTelemetry *ScanTelemetry
	for _, r := range results {
		targetLabel := formatTargetLabel(r.Target)
		if r.Network.IPInfoLoaded {
			ipInfoSeen = true
		}
		if batchTelemetry == nil && r.Summary.Telemetry != nil {
			batchTelemetry = r.Summary.Telemetry
		}

		netProps := netIntelProperties(r.Network)
		endpointProps := endpointProperties(r.Target)
		baseProps := append(append([]cdx.Property{}, netProps...), endpointProps...)
		if r.CoalescedFrom != "" {
			baseProps = append(baseProps, cdx.Property{
				Name:  "qaudit:scan:coalesced_from",
				Value: r.CoalescedFrom,
			})
		}

		if t := r.Transcript.TLS; t != nil {
			protoRef := fmt.Sprintf("protocol:tls:%s", targetLabel)
			var activeRefs []cdx.RelatedCryptographicAsset
			var dependsOn []string
			var provides []string

			if t.NegotiatedGroup != "" {
				grpRef := addAlgorithmTree(addComponent, addDep, t.NegotiatedGroup, cdx.CryptoPrimitiveKeyAgree)
				activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: grpRef})
				dependsOn = appendUnique(dependsOn, grpRef)
			}

			var cipherSuites []cdx.CipherSuite
			if t.NegotiatedCipher != "" {
				cipherAlgName, cipherPrim := extractCipherAlgorithm(t.NegotiatedCipher)
				cipherAlgRef := addAlgorithmComponent(addComponent, cipherAlgName, cipherPrim)
				activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: cipherAlgRef})
				dependsOn = appendUnique(dependsOn, cipherAlgRef)
				algs := []cdx.BOMReference{cdx.BOMReference(cipherAlgRef)}
				if hashAlgName := extractCipherHashAlgorithm(t.NegotiatedCipher); hashAlgName != "" {
					hashAlgRef := addAlgorithmComponent(addComponent, hashAlgName, cdx.CryptoPrimitiveHash)
					algs = append(algs, cdx.BOMReference(hashAlgRef))
				}
				suite := cdx.CipherSuite{
					Name:       t.NegotiatedCipher,
					Algorithms: &algs,
				}
				if ids := cipherSuiteOctets(t.NegotiatedCipherID, t.NegotiatedCipher); len(ids) > 0 {
					suite.Identifiers = &ids
				}
				cipherSuites = append(cipherSuites, suite)
			}
			if t.CSIPAUSTLSCCM8Supported && t.NegotiatedCipherID != 0xC0AE {
				ccm8AlgRef := addAlgorithmComponent(addComponent, "AES-128-CCM-8", cdx.CryptoPrimitiveAE)
				provides = appendUnique(provides, ccm8AlgRef)
				algs := []cdx.BOMReference{cdx.BOMReference(ccm8AlgRef)}
				ids := []string{"0xC0", "0xAE"}
				cipherSuites = append(cipherSuites, cdx.CipherSuite{
					Name:        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
					Algorithms:  &algs,
					Identifiers: &ids,
				})
			}

			for _, g := range t.PQCSupportedGroups {
				if g == "" {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, g, cdx.CryptoPrimitiveKEM)
				if g != t.NegotiatedGroup {
					provides = appendUnique(provides, ref)
				}
			}
			for _, g := range t.PureMLKEMGroups {
				if g == "" {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, g, cdx.CryptoPrimitiveKEM)
				if g != t.NegotiatedGroup {
					provides = appendUnique(provides, ref)
				}
			}
			for _, sig := range t.MLDSASignatureSchemes {
				if sig == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, sig, cdx.CryptoPrimitiveSignature)
				provides = appendUnique(provides, ref)
			}

			for i, cert := range t.Certificates {
				var leafExts []cdx.CertificateExtension
				if i == 0 || cert.Index == 0 {
					if len(t.MTLSAcceptableCADNs) > 0 {
						leafExts = append(leafExts, cdx.CertificateExtension{
							Custom: &cdx.CustomCertificateExtension{
								Name:  "qaudit:tls:certificate_authorities",
								Value: strings.Join(t.MTLSAcceptableCADNs, " | "),
							},
						})
					}
					if len(t.MTLSClientSigAlgs) > 0 {
						leafExts = append(leafExts, cdx.CertificateExtension{
							Custom: &cdx.CustomCertificateExtension{
								Name:  "qaudit:tls:client_signature_algorithms",
								Value: strings.Join(t.MTLSClientSigAlgs, ","),
							},
						})
					}
				}
				certRef := addCertComponents(addComponent, addDep, targetLabel, cert, leafExts...)
				if i == 0 || cert.Index == 0 {
					activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "certificate", Ref: certRef})
					dependsOn = appendUnique(dependsOn, certRef)
				}
			}

			protoProps := &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeTLS,
				Version: normalizeProtocolVersion(t.NegotiatedVersion),
			}
			if len(cipherSuites) > 0 {
				protoProps.CipherSuites = &cipherSuites
			}
			if len(activeRefs) > 0 {
				protoProps.RelatedCryptographicAssets = &activeRefs
			}

			tlsProps := append([]cdx.Property{}, baseProps...)
			tlsProps = append(tlsProps,
				cdx.Property{Name: "qaudit:pqc:negotiated_group", Value: t.NegotiatedGroup},
				cdx.Property{Name: "qaudit:pqc:obsolete_draft_kyber_only", Value: fmt.Sprintf("%t", t.ObsoleteDraftKyberOnly)},
				cdx.Property{Name: "qaudit:pqc:middlebox_clienthello_drop", Value: fmt.Sprintf("%t", t.MiddleboxPQCClientDrop)},
				cdx.Property{Name: "qaudit:pqc:mlkem1024_ready", Value: fmt.Sprintf("%t", isMLKEM1024Ready(t))},
				cdx.Property{Name: "qaudit:pqc:mldsa87_ready", Value: fmt.Sprintf("%t", isMLDSA87Ready(t))},
				cdx.Property{Name: "qaudit:pqc:hybrid_kex_negotiated", Value: fmt.Sprintf("%t", isHybridKEMName(strings.ToUpper(strings.TrimSpace(t.NegotiatedGroup))))},
			)
			if isTLSLegacyOrCleartext(t, r.ProbeStatus) {
				tlsProps = append(tlsProps, cdx.Property{
					Name:  "qaudit:transport:legacy_or_cleartext",
					Value: "true",
				})
			}
			if t.StartTLSProtocol != "" {
				tlsProps = append(tlsProps,
					cdx.Property{Name: "qaudit:tls:starttls_protocol", Value: t.StartTLSProtocol},
					cdx.Property{Name: "qaudit:tls:starttls_succeeded", Value: fmt.Sprintf("%t", t.StartTLSSucceeded)},
				)
			}
			probeStatus := r.ProbeStatus
			if probeStatus == "" {
				probeStatus = t.ProbeStatus
			}
			if probeStatus != "" {
				tlsProps = append(tlsProps, cdx.Property{
					Name:  "qaudit:probe:status",
					Value: string(probeStatus),
				})
			}
			if svcProto := serviceProtocol(r, t); svcProto != "" {
				tlsProps = append(tlsProps, cdx.Property{
					Name:  "qaudit:service:protocol",
					Value: svcProto,
				})
			}
			if len(t.SupportedVersions) > 0 {
				tlsProps = append(tlsProps, cdx.Property{
					Name:  "qaudit:tls:supported_versions",
					Value: strings.Join(t.SupportedVersions, ","),
				})
			}
			if len(t.PQCSupportedGroups) > 0 {
				tlsProps = append(tlsProps, cdx.Property{
					Name:  "qaudit:pqc:supported_groups",
					Value: strings.Join(t.PQCSupportedGroups, ","),
				})
			}
			if t.CSIPAUSTLSCCM8Supported {
				tlsProps = append(tlsProps, cdx.Property{
					Name:  "qaudit:csip_aus:tls_ccm8_supported",
					Value: "true",
				})
			}
			if t.QUICBlackholeDetected {
				tlsProps = append(tlsProps, cdx.Property{
					Name:  "qaudit:http:quic_blackhole",
					Value: "true",
				})
			}
			if t.MTLSClientCertRequested || t.MTLSClientCertRequired || t.MTLSPostHandshakeAuth ||
				len(t.MTLSAcceptableCADNs) > 0 || len(t.MTLSClientSigAlgs) > 0 || t.MTLSInternalCADisclosed {
				tlsProps = append(tlsProps,
					cdx.Property{Name: "qaudit:mtls:client_cert_requested", Value: fmt.Sprintf("%t", t.MTLSClientCertRequested)},
					cdx.Property{Name: "qaudit:mtls:client_cert_required", Value: fmt.Sprintf("%t", t.MTLSClientCertRequired)},
				)
				if t.MTLSPostHandshakeAuth {
					tlsProps = append(tlsProps, cdx.Property{
						Name:  "qaudit:tls:mtls_post_handshake_auth",
						Value: "true",
					})
				}
				if len(t.MTLSAcceptableCADNs) > 0 {
					tlsProps = append(tlsProps, cdx.Property{
						Name:  "qaudit:mtls:acceptable_ca_dns",
						Value: strings.Join(t.MTLSAcceptableCADNs, " | "),
					})
				}
				if len(t.MTLSClientSigAlgs) > 0 {
					tlsProps = append(tlsProps, cdx.Property{
						Name:  "qaudit:mtls:client_sig_algs",
						Value: strings.Join(t.MTLSClientSigAlgs, ","),
					})
				}
				if t.MTLSInternalCADisclosed {
					tlsProps = append(tlsProps, cdx.Property{
						Name:  "qaudit:tls:mtls_internal_ca_disclosed",
						Value: "true",
					})
				}
			}

			addComponent(cdx.Component{
				Type:   cdx.ComponentTypeCryptographicAsset,
				BOMRef: protoRef,
				Name:   fmt.Sprintf("TLS endpoint %s", targetLabel),
				CryptoProperties: &cdx.CryptoProperties{
					AssetType:          cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: protoProps,
				},
				Properties: &tlsProps,
			})
			addDep(protoRef, dependsOn, provides)
		}

		if q := r.Transcript.QUIC; q != nil {
			protoRef := fmt.Sprintf("protocol:quic:%s", targetLabel)
			var activeRefs []cdx.RelatedCryptographicAsset
			var dependsOn []string
			var provides []string

			if q.NegotiatedGroup != "" {
				grpRef := addAlgorithmTree(addComponent, addDep, q.NegotiatedGroup, cdx.CryptoPrimitiveKeyAgree)
				activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: grpRef})
				dependsOn = appendUnique(dependsOn, grpRef)
			}
			var cipherSuites []cdx.CipherSuite
			if q.NegotiatedCipher != "" {
				cipherAlgName, cipherPrim := extractCipherAlgorithm(q.NegotiatedCipher)
				cipherAlgRef := addAlgorithmComponent(addComponent, cipherAlgName, cipherPrim)
				activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: cipherAlgRef})
				dependsOn = appendUnique(dependsOn, cipherAlgRef)
				algs := []cdx.BOMReference{cdx.BOMReference(cipherAlgRef)}
				if hashAlgName := extractCipherHashAlgorithm(q.NegotiatedCipher); hashAlgName != "" {
					hashAlgRef := addAlgorithmComponent(addComponent, hashAlgName, cdx.CryptoPrimitiveHash)
					algs = append(algs, cdx.BOMReference(hashAlgRef))
				}
				suite := cdx.CipherSuite{
					Name:       q.NegotiatedCipher,
					Algorithms: &algs,
				}
				if ids := cipherSuiteOctets(0, q.NegotiatedCipher); len(ids) > 0 {
					suite.Identifiers = &ids
				}
				cipherSuites = append(cipherSuites, suite)
			}
			for _, g := range q.PQCSupportedGroups {
				if g == "" {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, g, cdx.CryptoPrimitiveKEM)
				if g != q.NegotiatedGroup {
					provides = appendUnique(provides, ref)
				}
			}
			for i, cert := range q.Certificates {
				certRef := addCertComponents(addComponent, addDep, targetLabel, cert)
				if i == 0 || cert.Index == 0 {
					activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "certificate", Ref: certRef})
					dependsOn = appendUnique(dependsOn, certRef)
				}
			}

			protoProps := &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeQUIC,
				Version: q.Version,
			}
			if len(cipherSuites) > 0 {
				protoProps.CipherSuites = &cipherSuites
			}
			if len(activeRefs) > 0 {
				protoProps.RelatedCryptographicAssets = &activeRefs
			}

			qProps := append(append([]cdx.Property{}, baseProps...),
				cdx.Property{Name: "qaudit:pqc:negotiated_group", Value: q.NegotiatedGroup},
			)
			addComponent(cdx.Component{
				Type:   cdx.ComponentTypeCryptographicAsset,
				BOMRef: protoRef,
				Name:   fmt.Sprintf("QUIC endpoint %s", targetLabel),
				CryptoProperties: &cdx.CryptoProperties{
					AssetType:          cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: protoProps,
				},
				Properties: &qProps,
			})
			addDep(protoRef, dependsOn, provides)
		}

		if d := r.Transcript.DTLS; d != nil {
			protoRef := fmt.Sprintf("protocol:dtls:%s", targetLabel)
			var activeRefs []cdx.RelatedCryptographicAsset
			var dependsOn []string
			var cipherSuites []cdx.CipherSuite

			if d.NegotiatedCipher != "" {
				cipherAlgName, cipherPrim := extractCipherAlgorithm(d.NegotiatedCipher)
				cipherAlgRef := addAlgorithmComponent(addComponent, cipherAlgName, cipherPrim)
				activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: cipherAlgRef})
				dependsOn = appendUnique(dependsOn, cipherAlgRef)
				algs := []cdx.BOMReference{cdx.BOMReference(cipherAlgRef)}
				if hashAlgName := extractCipherHashAlgorithm(d.NegotiatedCipher); hashAlgName != "" {
					hashAlgRef := addAlgorithmComponent(addComponent, hashAlgName, cdx.CryptoPrimitiveHash)
					algs = append(algs, cdx.BOMReference(hashAlgRef))
				}
				suite := cdx.CipherSuite{
					Name:       d.NegotiatedCipher,
					Algorithms: &algs,
				}
				if ids := cipherSuiteOctets(0, d.NegotiatedCipher); len(ids) > 0 {
					suite.Identifiers = &ids
				}
				cipherSuites = append(cipherSuites, suite)
			}
			for i, cert := range d.Certificates {
				certRef := addCertComponents(addComponent, addDep, targetLabel, cert)
				if i == 0 || cert.Index == 0 {
					activeRefs = append(activeRefs, cdx.RelatedCryptographicAsset{Type: "certificate", Ref: certRef})
					dependsOn = appendUnique(dependsOn, certRef)
				}
			}

			protoProps := &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeDTLS,
				Version: normalizeProtocolVersion(d.NegotiatedVersion),
			}
			if len(cipherSuites) > 0 {
				protoProps.CipherSuites = &cipherSuites
			}
			if len(activeRefs) > 0 {
				protoProps.RelatedCryptographicAssets = &activeRefs
			}

			var dtlsProps []cdx.Property
			dtlsProps = append(dtlsProps, baseProps...)
			if isLegacyVersion(d.NegotiatedVersion) {
				dtlsProps = append(dtlsProps, cdx.Property{
					Name:  "qaudit:transport:legacy_or_cleartext",
					Value: "true",
				})
			}
			var dtlsPropsPtr *[]cdx.Property
			if len(dtlsProps) > 0 {
				dtlsPropsPtr = &dtlsProps
			}
			addComponent(cdx.Component{
				Type:   cdx.ComponentTypeCryptographicAsset,
				BOMRef: protoRef,
				Name:   fmt.Sprintf("DTLS endpoint %s", targetLabel),
				CryptoProperties: &cdx.CryptoProperties{
					AssetType:          cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: protoProps,
				},
				Properties: dtlsPropsPtr,
			})
			addDep(protoRef, dependsOn, nil)
		}

		if s := r.Transcript.SSH; s != nil {
			protoRef := fmt.Sprintf("protocol:ssh:%s", targetLabel)
			var activeRefs []cdx.RelatedCryptographicAsset
			var dependsOn []string
			var provides []string

			if s.NegotiatedKex != "" && !isSSHPseudoKex(s.NegotiatedKex) {
				ref := addAlgorithmTree(addComponent, addDep, s.NegotiatedKex, cdx.CryptoPrimitiveKeyAgree)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				dependsOn = appendUnique(dependsOn, ref)
			}
			if s.NegotiatedHostKey != "" {
				ref := addAlgorithmComponent(addComponent, s.NegotiatedHostKey, cdx.CryptoPrimitiveSignature)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				dependsOn = appendUnique(dependsOn, ref)
			}

			for _, kex := range s.KexAlgorithms {
				if kex == "" || isSSHPseudoKex(kex) {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, kex, cdx.CryptoPrimitiveKeyAgree)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				if kex != s.NegotiatedKex {
					provides = appendUnique(provides, ref)
				}
			}
			for _, kex := range s.PQCKex {
				if kex == "" || isSSHPseudoKex(kex) {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, kex, cdx.CryptoPrimitiveKeyAgree)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				if kex != s.NegotiatedKex {
					provides = appendUnique(provides, ref)
				}
			}

			for _, hk := range s.CompositePQCHostKeys {
				if hk == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, hk, cdx.CryptoPrimitiveSignature)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				if hk != s.NegotiatedHostKey {
					provides = appendUnique(provides, ref)
				}
			}
			for _, hk := range s.PQCHostKeys {
				if hk == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, hk, cdx.CryptoPrimitiveSignature)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				if hk != s.NegotiatedHostKey {
					provides = appendUnique(provides, ref)
				}
			}
			for _, hk := range s.HostKeyAlgorithms {
				if hk == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, hk, cdx.CryptoPrimitiveSignature)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				if hk != s.NegotiatedHostKey {
					provides = appendUnique(provides, ref)
				}
			}
			for _, enc := range s.EncryptionC2S {
				if enc == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, enc, inferSSHEncryptionPrimitive(enc))
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}
			for _, mac := range s.MACC2S {
				if mac == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, mac, cdx.CryptoPrimitiveMAC)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}

			sshProps := append([]cdx.Property{}, baseProps...)
			sshProps = append(sshProps,
				cdx.Property{Name: "qaudit:ssh:terrapin", Value: string(s.Terrapin)},
				cdx.Property{Name: "qaudit:ssh:strict_kex", Value: fmt.Sprintf("%t", s.StrictKexSupported)},
			)
			if s.KEXPosture != "" {
				sshProps = append(sshProps, cdx.Property{
					Name:  "qaudit:ssh:kex_posture",
					Value: s.KEXPosture,
				})
			}
			if s.NegotiatedKex != "" {
				sshProps = append(sshProps, cdx.Property{
					Name:  "qaudit:ssh:negotiated_kex",
					Value: s.NegotiatedKex,
				})
			}
			if s.NegotiatedHostKey != "" {
				sshProps = append(sshProps, cdx.Property{
					Name:  "qaudit:ssh:negotiated_host_key",
					Value: s.NegotiatedHostKey,
				})
			}
			if len(s.CompositePQCHostKeys) > 0 {
				sshProps = append(sshProps, cdx.Property{
					Name:  "qaudit:pqc:ssh_host_keys",
					Value: strings.Join(s.CompositePQCHostKeys, ","),
				})
			} else if len(s.PQCHostKeys) > 0 {
				sshProps = append(sshProps, cdx.Property{
					Name:  "qaudit:pqc:ssh_host_keys",
					Value: strings.Join(s.PQCHostKeys, ","),
				})
			}
			if s.SSH1Supported {
				sshProps = append(sshProps,
					cdx.Property{
						Name:  "qaudit:ssh:ssh1_supported",
						Value: "true",
					},
					cdx.Property{
						Name:  "qaudit:transport:legacy_or_cleartext",
						Value: "true",
					},
				)
			}
			if len(s.PQCKex) > 0 {
				sshProps = append(sshProps, cdx.Property{
					Name:  "qaudit:pqc:ssh_kex",
					Value: strings.Join(s.PQCKex, ","),
				})
			}
			protoProps := &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeSSH,
				Version: s.Banner,
			}
			if len(activeRefs) > 0 {
				protoProps.RelatedCryptographicAssets = &activeRefs
			}
			addComponent(cdx.Component{
				Type:   cdx.ComponentTypeCryptographicAsset,
				BOMRef: protoRef,
				Name:   fmt.Sprintf("SSH endpoint %s", targetLabel),
				CryptoProperties: &cdx.CryptoProperties{
					AssetType:          cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: protoProps,
				},
				Properties: &sshProps,
			})
			addDep(protoRef, dependsOn, provides)
		}

		if ike := r.Transcript.IKEv2; ike != nil {
			protoRef := fmt.Sprintf("protocol:ikev2:%s", targetLabel)
			var activeRefs []cdx.RelatedCryptographicAsset
			var provides []string
			for _, grp := range ike.DHGroups {
				if grp == "" {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, grp, cdx.CryptoPrimitiveKeyAgree)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}
			for _, grp := range ike.ClassicalAcceptedGroups {
				if grp == "" {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, grp, cdx.CryptoPrimitiveKeyAgree)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}
			for _, kem := range ike.ADDKEMLKEMSupported {
				if kem == "" {
					continue
				}
				ref := addAlgorithmTree(addComponent, addDep, kem, cdx.CryptoPrimitiveKEM)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}
			for _, enc := range ike.EncryptionAlgorithms {
				if enc == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, enc, inferIKEEncryptionPrimitive(enc))
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}
			for _, prf := range ike.PRFAlgorithms {
				if prf == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, prf, cdx.CryptoPrimitiveKDF)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}
			for _, integ := range ike.IntegrityAlgorithms {
				if integ == "" {
					continue
				}
				ref := addAlgorithmComponent(addComponent, integ, cdx.CryptoPrimitiveMAC)
				activeRefs = appendUniqueAsset(activeRefs, "algorithm", ref)
				provides = appendUnique(provides, ref)
			}
			ikeProps := append([]cdx.Property{}, baseProps...)
			if len(ike.ADDKEMLKEMSupported) > 0 {
				ikeProps = append(ikeProps, cdx.Property{
					Name:  "qaudit:pqc:ikev2_addke",
					Value: strings.Join(ike.ADDKEMLKEMSupported, ","),
				})
			}
			if ike.PPKSupported {
				ikeProps = append(ikeProps, cdx.Property{
					Name:  "qaudit:ikev2:ppk_supported",
					Value: "true",
				})
			}
			if ike.TCP4500Used {
				ikeProps = append(ikeProps, cdx.Property{
					Name:  "qaudit:ikev2:tcp_4500",
					Value: "true",
				})
			}
			if ike.NATTDPort4500 {
				ikeProps = append(ikeProps, cdx.Property{
					Name:  "qaudit:ikev2:natt_4500",
					Value: "true",
				})
			}
			if ike.FragmentationSupported {
				ikeProps = append(ikeProps, cdx.Property{
					Name:  "qaudit:ikev2:fragmentation",
					Value: "true",
				})
			}
			if ike.SelectedProposal != "" {
				ikeProps = append(ikeProps, cdx.Property{
					Name:  "qaudit:ikev2:selected_proposal",
					Value: ike.SelectedProposal,
				})
			}
			var ikePropsPtr *[]cdx.Property
			if len(ikeProps) > 0 {
				ikePropsPtr = &ikeProps
			}
			protoProps := &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeIKE,
				Version: "2.0",
			}
			if len(activeRefs) > 0 {
				protoProps.RelatedCryptographicAssets = &activeRefs
			}
			addComponent(cdx.Component{
				Type:   cdx.ComponentTypeCryptographicAsset,
				BOMRef: protoRef,
				Name:   fmt.Sprintf("IKEv2 endpoint %s", targetLabel),
				CryptoProperties: &cdx.CryptoProperties{
					AssetType:          cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: protoProps,
				},
				Properties: ikePropsPtr,
			})
			addDep(protoRef, nil, provides)
		}
	}

	if ipInfoSeen {
		metaProps = append(metaProps, cdx.Property{
			Name:  "qaudit:attribution:ipinfo",
			Value: IPInfoAttribution,
		})
	}

	var vulns []cdx.Vulnerability
	epssSeen := false
	for _, r := range results {
		targetLabel := formatTargetLabel(r.Target)
		for idx, v := range r.Vulnerabilities {
			if v.EPSS != nil {
				epssSeen = true
			}
			affectRef := fmt.Sprintf("endpoint:%s", targetLabel)
			if v.MatchedPURL != "" {
				affectRef = v.MatchedPURL
			} else if v.MatchedCPE != "" {
				affectRef = v.MatchedCPE
			}
			addComponent(cdx.Component{
				Type:   cdx.ComponentTypeCryptographicAsset,
				BOMRef: affectRef,
				Name:   v.ComponentName,
			})

			af := []cdx.Affects{{Ref: affectRef}}
			vuln := cdx.Vulnerability{
				BOMRef:  fmt.Sprintf("vuln:%s:%s:%d", targetLabel, v.CVEID, idx),
				ID:      v.CVEID,
				Affects: &af,
				Analysis: &cdx.VulnerabilityAnalysis{
					State:         cdx.ImpactAnalysisState(v.VEXState),
					Justification: cdx.ImpactAnalysisJustification(v.VEXJustification),
					Detail:        v.VEXDetail,
				},
			}
			if v.SourceName != "" || v.SourceURL != "" {
				vuln.Source = &cdx.Source{Name: v.SourceName, URL: v.SourceURL}
			}
			var ratings []cdx.VulnerabilityRating
			if v.CVSSv4 > 0 {
				sc := float64(v.CVSSv4)
				ratings = append(ratings, cdx.VulnerabilityRating{Score: &sc, Method: cdx.ScoringMethodCVSSv4})
			}
			if v.CVSSv3 > 0 {
				sc := float64(v.CVSSv3)
				ratings = append(ratings, cdx.VulnerabilityRating{Score: &sc, Method: cdx.ScoringMethodCVSSv31})
			}
			if len(ratings) > 0 {
				vuln.Ratings = &ratings
			}
			if len(v.Aliases) > 0 {
				advs := make([]cdx.Advisory, len(v.Aliases))
				for i, a := range v.Aliases {
					advs[i] = cdx.Advisory{Title: a}
				}
				vuln.Advisories = &advs
			}
			var cwes []int
			for _, cwe := range v.CWEs {
				var num int
				if _, err := fmt.Sscanf(cwe, "CWE-%d", &num); err == nil && num > 0 {
					cwes = append(cwes, num)
				}
			}
			if len(cwes) > 0 {
				vuln.CWEs = &cwes
			}
			var vProps []cdx.Property
			if v.KEV != nil {
				vProps = append(vProps,
					cdx.Property{Name: "qaudit:kev:dateAdded", Value: v.KEV.DateAdded},
					cdx.Property{Name: "qaudit:kev:dueDate", Value: v.KEV.DueDate},
					cdx.Property{Name: "qaudit:kev:ransomware", Value: v.KEV.KnownRansomwareCampaignUse},
					cdx.Property{Name: "qaudit:kev:forensicTriage", Value: fmt.Sprintf("%t", v.KEV.ForensicTriageRequired)},
				)
			}
			if v.EPSS != nil {
				vProps = append(vProps,
					cdx.Property{Name: "qaudit:epss:score", Value: fmt.Sprintf("%.5f", v.EPSS.Score)},
					cdx.Property{Name: "qaudit:epss:percentile", Value: fmt.Sprintf("%.5f", v.EPSS.Percentile)},
					cdx.Property{Name: "qaudit:epss:model", Value: v.EPSS.ModelVersion},
				)
			}
			if v.SSVC != nil {
				vProps = append(vProps, cdx.Property{
					Name:  "qaudit:ssvc:vector",
					Value: fmt.Sprintf("E:%s/A:%s/T:%s", v.SSVC.Exploitation, v.SSVC.Automatable, v.SSVC.TechnicalImpact),
				})
			}
			if len(vProps) > 0 {
				vuln.Properties = &vProps
			}
			vulns = append(vulns, vuln)
		}
	}
	if epssSeen {
		metaProps = append(metaProps, cdx.Property{
			Name:  "qaudit:attribution:epss",
			Value: FIRSTEPSSAttribution,
		})
	}
	if len(metaProps) > 0 {
		bom.Metadata.Properties = &metaProps
	}
	if batchTelemetry != nil {
		ApplyCBOMTelemetry(bom, batchTelemetry)
	}
	if comps == nil {
		comps = []cdx.Component{}
	}
	bom.Components = &comps
	if len(deps) > 0 {
		bom.Dependencies = &deps
	}
	if len(vulns) > 0 {
		bom.Vulnerabilities = &vulns
	}
	bom.SerialNumber = deterministicBOMSerial(toolVersion, comps, deps, vulns)
	return bom
}

// WriteCycloneDX encodes a strict CycloneDX v1.7.2 CBOM to w as pretty-printed JSON.
func WriteCycloneDX(w io.Writer, toolVersion string, results ...ScanResult) error {
	bom := BuildCycloneDX(toolVersion, results...)
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.Encode(bom)
}

type hybridSpec struct {
	classical string
	pqc       string
	qLevel    int
}

var rfc10024Hybrids = map[string]hybridSpec{
	"X25519MLKEM768":        {classical: "X25519", pqc: "ML-KEM-768", qLevel: 3},
	"SECP256R1MLKEM768":     {classical: "secp256r1", pqc: "ML-KEM-768", qLevel: 3},
	"SECP384R1MLKEM1024":    {classical: "secp384r1", pqc: "ML-KEM-1024", qLevel: 5},
	"MLKEM768X25519-SHA256": {classical: "X25519", pqc: "ML-KEM-768", qLevel: 3},
}

func addAlgorithmTree(
	add func(cdx.Component),
	addDep func(ref string, dependsOn []string, provides []string),
	name string,
	defaultPrimitive cdx.CryptoPrimitive,
) string {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if spec, ok := rfc10024Hybrids[upper]; ok {
		combRef := addAlgorithmComponent(add, name, cdx.CryptoPrimitiveCombiner)
		classicalRef := addAlgorithmComponent(add, spec.classical, cdx.CryptoPrimitiveKeyAgree)
		pqcRef := addAlgorithmComponent(add, spec.pqc, cdx.CryptoPrimitiveKEM)
		addDep(combRef, []string{classicalRef, pqcRef}, nil)
		return combRef
	}
	return addAlgorithmComponent(add, name, defaultPrimitive)
}

func addAlgorithmComponent(add func(cdx.Component), name string, primitive cdx.CryptoPrimitive) string {
	if name == "" {
		return ""
	}
	ref := "alg:" + name
	qLevel := pqcQuantumLevel(name)
	add(cdx.Component{
		Type:   cdx.ComponentTypeCryptographicAsset,
		BOMRef: ref,
		Name:   name,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				Primitive:                primitive,
				ParameterSetIdentifier:   name,
				AlgorithmFamily:          InferAlgorithmFamily(name),
				EllipticCurve:            ClosedEllipticCurveEnum(name),
				NistQuantumSecurityLevel: &qLevel,
			},
		},
	})
	return ref
}

func addCertComponents(add func(cdx.Component), addDep func(ref string, dependsOn []string, provides []string), targetLabel string, cert CertInfo, extraExts ...cdx.CertificateExtension) string {
	keyRef := fmt.Sprintf("key:%s:%s:%d", cert.KeyAlgorithm, cert.SPKISHA256, cert.KeyBits)
	var keyAssets []cdx.RelatedCryptographicAsset
	var combRef string
	if cert.Composite != nil && cert.Composite.CombinerName != "" {
		combRef = addAlgorithmComponent(add, cert.Composite.CombinerName, cdx.CryptoPrimitiveCombiner)
		pqcName := cert.Composite.PQCParameterSet
		if pqcName == "" {
			pqcName = cert.Composite.PQCAlgorithm
		}
		var compDeps []string
		if pqcName != "" {
			compDeps = append(compDeps, addAlgorithmComponent(add, pqcName, cdx.CryptoPrimitiveSignature))
		}
		if cert.Composite.ClassicalAlgorithm != "" {
			compDeps = append(compDeps, addAlgorithmComponent(add, cert.Composite.ClassicalAlgorithm, cdx.CryptoPrimitiveSignature))
		}
		if len(compDeps) > 0 && addDep != nil {
			addDep(combRef, compDeps, nil)
		}
		keyAssets = append(keyAssets, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: combRef})
	} else if cert.KeyAlgorithm != "" {
		keyAlgRef := addAlgorithmComponent(add, cert.KeyAlgorithm, inferKeyPrimitive(cert.KeyAlgorithm))
		keyAssets = append(keyAssets, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: keyAlgRef})
	}
	rmProps := &cdx.RelatedCryptoMaterialProperties{
		Type: cdx.RelatedCryptoMaterialTypePublicKey,
		ID:   cert.SPKISHA256,
	}
	if cert.KeyBits > 0 {
		sz := cert.KeyBits
		rmProps.Size = &sz
	}
	if cert.SPKISHA256 != "" {
		rmProps.Fingerprint = &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: cert.SPKISHA256}
	}
	if len(keyAssets) > 0 {
		rmProps.RelatedCryptographicAssets = &keyAssets
	}
	keyName := cert.KeyAlgorithm + " public key"
	if cert.Curve != "" {
		keyName = fmt.Sprintf("%s public key (%s)", cert.KeyAlgorithm, cert.Curve)
	}
	add(cdx.Component{
		Type:   cdx.ComponentTypeCryptographicAsset,
		BOMRef: keyRef,
		Name:   keyName,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: rmProps,
		},
	})

	certRef := fmt.Sprintf("cert:%s:%s:%d", targetLabel, cert.SHA256, cert.Index)
	certAssets := []cdx.RelatedCryptographicAsset{
		{Type: "public-key", Ref: keyRef},
	}
	if cert.SignatureAlgorithm != "" && (cert.Composite == nil || cert.SignatureAlgorithm != cert.Composite.CombinerName) {
		sigAlgRef := addAlgorithmComponent(add, cert.SignatureAlgorithm, cdx.CryptoPrimitiveSignature)
		certAssets = append(certAssets, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: sigAlgRef})
	}
	if combRef != "" {
		certAssets = append(certAssets, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: combRef})
	}
	var exts []cdx.CertificateExtension
	if cert.IsCA {
		exts = append(exts, cdx.CertificateExtension{
			Common: &cdx.CommonCertificateExtension{Name: cdx.CertExtBasicConstraints, Value: "CA:TRUE"},
		})
	}
	if len(cert.SANs) > 0 {
		exts = append(exts, cdx.CertificateExtension{
			Common: &cdx.CommonCertificateExtension{Name: cdx.CertExtSubjectAlternativeName, Value: strings.Join(cert.SANs, ",")},
		})
	}
	var certProps []cdx.Property
	if cert.HardwareModuleType != "" || cert.HardwareModuleSerial != "" {
		exts = append(exts, cdx.CertificateExtension{
			Custom: &cdx.CustomCertificateExtension{
				Name:  "1.3.6.1.5.5.7.8.4",
				Value: fmt.Sprintf("hwType=%s;hwSerialNum=%s", cert.HardwareModuleType, cert.HardwareModuleSerial),
			},
		})
		if cert.HardwareModuleType != "" {
			certProps = append(certProps, cdx.Property{Name: "qaudit:ieee2030_5:hw_type", Value: cert.HardwareModuleType})
		}
		if cert.HardwareModuleSerial != "" {
			certProps = append(certProps, cdx.Property{Name: "qaudit:ieee2030_5:hw_serial_num", Value: cert.HardwareModuleSerial})
		}
	}
	if cert.LFDI != "" {
		certProps = append(certProps, cdx.Property{Name: "qaudit:ieee2030_5:lfdi", Value: cert.LFDI})
	}
	if cert.SFDI != "" {
		certProps = append(certProps, cdx.Property{Name: "qaudit:ieee2030_5:sfdi", Value: cert.SFDI})
	}
	if cert.IndefiniteValidity {
		certProps = append(certProps, cdx.Property{Name: "qaudit:cert:indefinite_validity", Value: "true"})
	}
	exts = append(exts, extraExts...)
	cp := &cdx.CertificateProperties{
		SerialNumber:               cert.SerialNumber,
		SubjectName:                cert.Subject,
		IssuerName:                 cert.Issuer,
		NotValidBefore:             cert.NotBefore.UTC().Format(time.RFC3339),
		NotValidAfter:              cert.NotAfter.UTC().Format(time.RFC3339),
		CertificateFormat:          "X.509",
		CertificateFileExtension:   "der",
		RelatedCryptographicAssets: &certAssets,
	}
	if cert.SHA256 != "" {
		cp.Fingerprint = &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: cert.SHA256}
	}
	if len(exts) > 0 {
		cp.CertificateExtensions = &exts
	}
	comp := cdx.Component{
		Type:   cdx.ComponentTypeCryptographicAsset,
		BOMRef: certRef,
		Name:   cert.Subject,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:             cdx.CryptoAssetTypeCertificate,
			CertificateProperties: cp,
		},
	}
	if len(certProps) > 0 {
		comp.Properties = &certProps
	}
	add(comp)
	return certRef
}

func inferKeyPrimitive(keyAlg string) cdx.CryptoPrimitive {
	u := strings.ToUpper(keyAlg)
	switch {
	case strings.Contains(u, "ML-KEM"), strings.Contains(u, "MLKEM"):
		return cdx.CryptoPrimitiveKEM
	case strings.Contains(u, "X25519"), strings.Contains(u, "X448"), strings.Contains(u, "ECDH"), strings.Contains(u, "DH"):
		return cdx.CryptoPrimitiveKeyAgree
	default:
		return cdx.CryptoPrimitiveSignature
	}
}

func extractCipherAlgorithm(cipherSuite string) (string, cdx.CryptoPrimitive) {
	u := strings.ToUpper(cipherSuite)
	switch {
	case strings.Contains(u, "AES_256_GCM"), strings.Contains(u, "AES-256-GCM"):
		return "AES-256-GCM", cdx.CryptoPrimitiveAE
	case strings.Contains(u, "AES_128_GCM"), strings.Contains(u, "AES-128-GCM"):
		return "AES-128-GCM", cdx.CryptoPrimitiveAE
	case strings.Contains(u, "AES_128_CCM_8"), strings.Contains(u, "AES-128-CCM-8"):
		return "AES-128-CCM-8", cdx.CryptoPrimitiveAE
	case strings.Contains(u, "AES_128_CCM"), strings.Contains(u, "AES-128-CCM"):
		return "AES-128-CCM", cdx.CryptoPrimitiveAE
	case strings.Contains(u, "AES_256_CBC"), strings.Contains(u, "AES-256-CBC"):
		return "AES-256-CBC", cdx.CryptoPrimitiveBlockCipher
	case strings.Contains(u, "AES_128_CBC"), strings.Contains(u, "AES-128-CBC"):
		return "AES-128-CBC", cdx.CryptoPrimitiveBlockCipher
	case strings.Contains(u, "CHACHA20_POLY1305"), strings.Contains(u, "CHACHA20-POLY1305"):
		return "ChaCha20-Poly1305", cdx.CryptoPrimitiveAE
	case strings.Contains(u, "3DES"):
		return "3DES", cdx.CryptoPrimitiveBlockCipher
	case strings.Contains(u, "RC4"):
		return "RC4", cdx.CryptoPrimitiveStreamCipher
	default:
		return cipherSuite, cdx.CryptoPrimitiveBlockCipher
	}
}

// InferAlgorithmFamily maps an algorithm or parameter set identifier to a CycloneDX 1.7
// cryptography-defs.schema.json#/definitions/algorithmFamiliesEnum value, or "" when
// no registry family applies.
func InferAlgorithmFamily(name string) string {
	u := strings.ToUpper(strings.TrimSpace(name))
	if isHybridKEMName(u) {
		return ""
	}
	switch {
	case strings.Contains(u, "SNTRUP"), strings.Contains(u, "KYBER"):
		return ""
	case strings.Contains(u, "MLKEM"), strings.Contains(u, "ML-KEM"):
		return "ML-KEM"
	case strings.Contains(u, "MLDSA"), strings.Contains(u, "ML-DSA"):
		return "ML-DSA"
	case strings.Contains(u, "SLH"):
		return "SLH-DSA"
	case strings.Contains(u, "ECDSA"):
		return "ECDSA"
	case strings.Contains(u, "ED25519"), strings.Contains(u, "ED448"), strings.Contains(u, "EDDSA"):
		return "EdDSA"
	case strings.Contains(u, "X25519"), strings.Contains(u, "X448"), strings.Contains(u, "SECP"),
		strings.Contains(u, "P-256"), strings.Contains(u, "P-384"), strings.Contains(u, "P-521"), strings.Contains(u, "ECDH"):
		return "ECDH"
	case strings.Contains(u, "RSA"):
		switch {
		case strings.Contains(u, "PSS"):
			return "RSASSA-PSS"
		case strings.Contains(u, "OAEP"):
			return "RSAES-OAEP"
		case strings.Contains(u, "PKCS1"), strings.Contains(u, "WITHRSA"):
			return "RSASSA-PKCS1"
		default:
			return ""
		}
	case strings.Contains(u, "FFDHE"), strings.Contains(u, "MODP"), strings.Contains(u, "DH"):
		return "FFDH"
	case strings.Contains(u, "AES"):
		return "AES"
	case strings.Contains(u, "CHACHA20"):
		return "ChaCha20"
	case strings.Contains(u, "3DES"):
		return "3DES"
	case strings.Contains(u, "RC4"):
		return "RC4"
	case strings.Contains(u, "SHA-256"), strings.Contains(u, "SHA256"),
		strings.Contains(u, "SHA-384"), strings.Contains(u, "SHA384"),
		strings.Contains(u, "SHA-512"), strings.Contains(u, "SHA512"),
		strings.Contains(u, "SHA-224"), strings.Contains(u, "SHA224"):
		return "SHA-2"
	case strings.Contains(u, "SHA-1"), strings.Contains(u, "SHA1"):
		return "SHA-1"
	default:
		return ""
	}
}

func isHybridKEMName(upper string) bool {
	if _, ok := rfc10024Hybrids[upper]; ok {
		return true
	}
	hasMLKEM := strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-KEM")
	hasClassical := strings.Contains(upper, "X25519") || strings.Contains(upper, "X448") ||
		strings.Contains(upper, "SECP256R1") || strings.Contains(upper, "SECP384R1") ||
		strings.Contains(upper, "P256") || strings.Contains(upper, "P384")
	return hasMLKEM && hasClassical
}

// ClosedEllipticCurveEnum maps an algorithm or curve identifier to a CycloneDX 1.7
// cryptography-defs.schema.json#/definitions/ellipticCurvesEnum namespace/name identifier.
func ClosedEllipticCurveEnum(name string) string {
	u := strings.ToUpper(name)
	if strings.Contains(u, "MLKEM") || strings.Contains(u, "ML-KEM") {
		return ""
	}
	switch {
	case strings.Contains(u, "SECP256R1"), strings.Contains(u, "P-256"), strings.Contains(u, "P256"):
		return "nist/P-256"
	case strings.Contains(u, "SECP384R1"), strings.Contains(u, "P-384"), strings.Contains(u, "P384"):
		return "nist/P-384"
	case strings.Contains(u, "SECP521R1"), strings.Contains(u, "P-521"), strings.Contains(u, "P521"):
		return "nist/P-521"
	case strings.Contains(u, "ED25519"):
		return "other/Ed25519"
	case strings.Contains(u, "X25519"), strings.Contains(u, "CURVE25519"):
		return "other/Curve25519"
	case strings.Contains(u, "ED448"):
		return "other/Ed448"
	case strings.Contains(u, "X448"), strings.Contains(u, "CURVE448"):
		return "other/Curve448"
	default:
		return ""
	}
}

func normalizeProtocolVersion(v string) string {
	v = strings.TrimSpace(v)
	for _, prefix := range []string{"TLS ", "TLSv", "DTLS ", "DTLSv"} {
		if strings.HasPrefix(v, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(v, prefix))
		}
	}
	return v
}

func extractCipherHashAlgorithm(cipherSuite string) string {
	u := strings.ToUpper(strings.TrimSpace(cipherSuite))
	switch {
	case strings.HasSuffix(u, "_SHA384"), strings.HasSuffix(u, "-SHA384"):
		return "SHA-384"
	case strings.HasSuffix(u, "_SHA256"), strings.HasSuffix(u, "-SHA256"):
		return "SHA-256"
	case strings.HasSuffix(u, "_SHA512"), strings.HasSuffix(u, "-SHA512"):
		return "SHA-512"
	case strings.HasSuffix(u, "_SHA"), strings.HasSuffix(u, "-SHA"),
		strings.HasSuffix(u, "_SHA1"), strings.HasSuffix(u, "-SHA1"):
		return "SHA-1"
	default:
		return ""
	}
}

var ianaCipherSuiteIDs = map[string]uint16{
	"TLS_AES_128_GCM_SHA256":                        0x1301,
	"TLS_AES_256_GCM_SHA384":                        0x1302,
	"TLS_CHACHA20_POLY1305_SHA256":                  0x1303,
	"TLS_AES_128_CCM_SHA256":                        0x1304,
	"TLS_AES_128_CCM_8_SHA256":                      0x1305,
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256":       0xC02B,
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384":       0xC02C,
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":         0xC02F,
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":         0xC030,
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": 0xCCA9,
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":   0xCCA8,
	"TLS_ECDHE_ECDSA_WITH_AES_128_CCM":              0xC0AC,
	"TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8":            0xC0AE,
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256":       0xC023,
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384":       0xC024,
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA":          0xC009,
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA":          0xC00A,
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256":         0xC027,
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":            0xC013,
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA":            0xC014,
	"TLS_RSA_WITH_AES_128_GCM_SHA256":               0x009C,
	"TLS_RSA_WITH_AES_256_GCM_SHA384":               0x009D,
	"TLS_RSA_WITH_AES_128_CBC_SHA256":               0x003C,
	"TLS_RSA_WITH_AES_128_CBC_SHA":                  0x002F,
	"TLS_RSA_WITH_AES_256_CBC_SHA":                  0x0035,
	"TLS_RSA_WITH_3DES_EDE_CBC_SHA":                 0x000A,
}

func cipherSuiteOctets(id uint16, name string) []string {
	if id == 0 && name != "" {
		if mapped, ok := ianaCipherSuiteIDs[strings.ToUpper(strings.TrimSpace(name))]; ok {
			id = mapped
		}
	}
	if id == 0 {
		return nil
	}
	return []string{
		fmt.Sprintf("0x%02X", byte(id>>8)),
		fmt.Sprintf("0x%02X", byte(id)),
	}
}

func endpointProperties(t Target) []cdx.Property {
	role := strings.TrimSpace(t.Tags["service_role"])
	if role == "" {
		return nil
	}
	return []cdx.Property{
		{Name: "qaudit:endpoint:service_role", Value: role},
	}
}

func netIntelProperties(n NetworkContext) []cdx.Property {
	var props []cdx.Property
	if n.Vendor != "" {
		props = append(props, cdx.Property{Name: "qaudit:netintel:vendor", Value: n.Vendor})
	}
	if n.Category != "" {
		props = append(props, cdx.Property{Name: "qaudit:netintel:category", Value: n.Category})
	}
	if n.Region != "" {
		props = append(props, cdx.Property{Name: "qaudit:netintel:region", Value: n.Region})
	}
	if n.ASN != 0 {
		props = append(props, cdx.Property{Name: "qaudit:netintel:asn", Value: fmt.Sprintf("AS%d", n.ASN)})
	}
	if n.CountryCode != "" {
		props = append(props, cdx.Property{Name: "qaudit:netintel:country", Value: n.CountryCode})
	}
	if n.EdgePoP != "" {
		props = append(props, cdx.Property{Name: "qaudit:netintel:edge_pop", Value: n.EdgePoP})
	}
	return props
}

func pqcQuantumLevel(name string) int {
	upper := strings.ToUpper(name)
	if strings.Contains(upper, "KYBER") {
		return 0
	}
	if strings.Contains(upper, "SLH-DSA") {
		switch {
		case strings.Contains(upper, "-256S"), strings.Contains(upper, "-256F"):
			return 5
		case strings.Contains(upper, "-192S"), strings.Contains(upper, "-192F"):
			return 3
		case strings.Contains(upper, "-128S"), strings.Contains(upper, "-128F"):
			return 1
		}
	}
	switch {
	case strings.Contains(upper, "1024"), strings.Contains(upper, "MLDSA87"), strings.Contains(upper, "ML-DSA-87"),
		strings.Contains(upper, "AES-256"), strings.Contains(upper, "AES_256"), strings.Contains(upper, "CHACHA20"):
		return 5
	case strings.Contains(upper, "768"), strings.Contains(upper, "MLDSA65"), strings.Contains(upper, "ML-DSA-65"),
		strings.Contains(upper, "SNTRUP761"), strings.Contains(upper, "AES-192"), strings.Contains(upper, "AES_192"):
		return 3
	case strings.Contains(upper, "512"), strings.Contains(upper, "MLDSA44"), strings.Contains(upper, "ML-DSA-44"),
		strings.Contains(upper, "AES-128"), strings.Contains(upper, "AES_128"):
		return 1
	default:
		return 0
	}
}

func appendUnique(slice []string, item string) []string {
	if item == "" || slices.Contains(slice, item) {
		return slice
	}
	return append(slice, item)
}

func appendUniqueAsset(assets []cdx.RelatedCryptographicAsset, assetType, ref string) []cdx.RelatedCryptographicAsset {
	if ref == "" {
		return assets
	}
	for _, a := range assets {
		if a.Type == assetType && a.Ref == ref {
			return assets
		}
	}
	return append(assets, cdx.RelatedCryptographicAsset{Type: assetType, Ref: ref})
}

func isSSHPseudoKex(name string) bool {
	u := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(u, "ext-info-") || strings.HasPrefix(u, "kex-strict-")
}

func inferSSHEncryptionPrimitive(name string) cdx.CryptoPrimitive {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(u, "GCM"), strings.Contains(u, "POLY1305"), strings.Contains(u, "CCM"):
		return cdx.CryptoPrimitiveAE
	case strings.Contains(u, "ARCFOUR"), strings.Contains(u, "RC4"):
		return cdx.CryptoPrimitiveStreamCipher
	default:
		return cdx.CryptoPrimitiveBlockCipher
	}
}

func inferIKEEncryptionPrimitive(name string) cdx.CryptoPrimitive {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(u, "GCM"), strings.Contains(u, "CCM"), strings.Contains(u, "POLY1305"):
		return cdx.CryptoPrimitiveAE
	default:
		return cdx.CryptoPrimitiveBlockCipher
	}
}

func serviceProtocol(r ScanResult, t *TLSTranscript) string {
	if t != nil && t.StartTLSProtocol != "" {
		return strings.ToLower(strings.TrimSpace(t.StartTLSProtocol))
	}
	if r.Target.Port == 465 {
		return "smtps"
	}
	if r.Service != nil {
		if p := strings.TrimSpace(r.Service.Product); p != "" {
			return p
		}
		if r.Service.Role != "" && r.Service.Role != ServiceRoleUnknown {
			return string(r.Service.Role)
		}
	}
	return ""
}

func formatTargetLabel(t Target) string {
	host := t.FQDN
	if host == "" {
		host = t.IP
	}
	return fmt.Sprintf("%s:%d", host, t.Port)
}

func deterministicBOMTimestamp(results []ScanResult) string {
	var latest time.Time
	for _, r := range results {
		if r.CompletedAt.After(latest) {
			latest = r.CompletedAt
		} else if r.StartedAt.After(latest) {
			latest = r.StartedAt
		}
	}
	if !latest.IsZero() {
		return latest.UTC().Format(time.RFC3339)
	}
	return time.Now().UTC().Format(time.RFC3339)
}

func deterministicBOMSerial(toolVersion string, comps []cdx.Component, deps []cdx.Dependency, vulns []cdx.Vulnerability) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "tool=%s\n", toolVersion)
	for _, c := range comps {
		_, _ = fmt.Fprintf(h, "comp=%s|%s\n", c.BOMRef, c.Name)
	}
	for _, d := range deps {
		_, _ = fmt.Fprintf(h, "dep=%s\n", d.Ref)
		if d.Dependencies != nil {
			for _, ref := range *d.Dependencies {
				_, _ = fmt.Fprintf(h, "  depends=%s\n", ref)
			}
		}
		if d.Provides != nil {
			for _, ref := range *d.Provides {
				_, _ = fmt.Fprintf(h, "  provides=%s\n", ref)
			}
		}
	}
	for _, v := range vulns {
		_, _ = fmt.Fprintf(h, "vuln=%s|%s\n", v.BOMRef, v.ID)
	}
	sum := h.Sum(nil)
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ApplyCBOMTelemetry attaches qaudit:telemetry:* properties to bom.Metadata.Properties.
func ApplyCBOMTelemetry(bom *cdx.BOM, t *ScanTelemetry) {
	if bom == nil || t == nil {
		return
	}
	if bom.Metadata == nil {
		bom.Metadata = &cdx.Metadata{}
	}
	var props []cdx.Property
	if bom.Metadata.Properties != nil {
		for _, p := range *bom.Metadata.Properties {
			if !strings.HasPrefix(p.Name, "qaudit:telemetry:") {
				props = append(props, p)
			}
		}
	}
	props = append(props,
		cdx.Property{Name: "qaudit:telemetry:resolve_ms", Value: fmt.Sprintf("%d", t.ResolveDurationMs)},
		cdx.Property{Name: "qaudit:telemetry:coalesce_ms", Value: fmt.Sprintf("%d", t.CoalesceDurationMs)},
		cdx.Property{Name: "qaudit:telemetry:probe_ms", Value: fmt.Sprintf("%d", t.ProbeDurationMs)},
		cdx.Property{Name: "qaudit:telemetry:cbom_emit_ms", Value: fmt.Sprintf("%d", t.CBOMEmitDurationMs)},
		cdx.Property{Name: "qaudit:telemetry:total_ms", Value: fmt.Sprintf("%d", t.TotalDurationMs)},
		cdx.Property{Name: "qaudit:telemetry:p50_handshake_ms", Value: fmt.Sprintf("%d", t.P50HandshakeMs)},
		cdx.Property{Name: "qaudit:telemetry:p95_handshake_ms", Value: fmt.Sprintf("%d", t.P95HandshakeMs)},
		cdx.Property{Name: "qaudit:telemetry:coalesced_hits", Value: fmt.Sprintf("%d", t.CoalescedHits)},
	)
	bom.Metadata.Properties = &props
}

func isMLKEM1024Ready(t *TLSTranscript) bool {
	if t == nil {
		return false
	}
	check := func(s string) bool {
		u := strings.ToUpper(s)
		return strings.Contains(u, "MLKEM1024") || strings.Contains(u, "ML-KEM-1024")
	}
	if check(t.NegotiatedGroup) {
		return true
	}
	for _, g := range t.PQCSupportedGroups {
		if check(g) {
			return true
		}
	}
	for _, g := range t.PureMLKEMGroups {
		if check(g) {
			return true
		}
	}
	return false
}

func isMLDSA87Ready(t *TLSTranscript) bool {
	if t == nil {
		return false
	}
	check := func(s string) bool {
		u := strings.ToUpper(s)
		return strings.Contains(u, "MLDSA87") || strings.Contains(u, "ML-DSA-87")
	}
	for _, sig := range t.MLDSASignatureSchemes {
		if check(sig) {
			return true
		}
	}
	for _, cert := range t.Certificates {
		if check(cert.SignatureAlgorithm) || check(cert.KeyAlgorithm) {
			return true
		}
	}
	return false
}

func isTLSLegacyOrCleartext(t *TLSTranscript, resultStatus ProbeStatus) bool {
	if t == nil {
		return false
	}
	if resultStatus == ProbeStatusEgressBlocked || t.ProbeStatus == ProbeStatusEgressBlocked {
		return false
	}
	if t.StartTLSProtocol != "" && !t.StartTLSSucceeded {
		return true
	}
	if isLegacyVersion(t.NegotiatedVersion) {
		return true
	}
	for _, v := range t.SupportedVersions {
		if isLegacyVersion(v) {
			return true
		}
	}
	cu := strings.ToUpper(t.NegotiatedCipher)
	if strings.Contains(cu, "NULL") || strings.Contains(cu, "CLEARTEXT") {
		return true
	}
	for _, ws := range t.WeakSuites {
		wu := strings.ToUpper(ws)
		if strings.Contains(wu, "NULL") || strings.Contains(wu, "CLEARTEXT") {
			return true
		}
	}
	return false
}

func isLegacyVersion(ver string) bool {
	u := strings.ToUpper(strings.TrimSpace(ver))
	switch u {
	case "SSLV2", "SSL 2.0", "SSLV3", "SSL 3.0",
		"TLS 1.0", "TLSV1.0", "TLS 1.1", "TLSV1.1",
		"DTLS 1.0", "DTLSV1.0", "CLEARTEXT":
		return true
	default:
		return false
	}
}
