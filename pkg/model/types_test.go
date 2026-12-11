package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestProbeStatusConstants(t *testing.T) {
	cases := []struct {
		got  ProbeStatus
		want string
	}{
		{ProbeStatusOK, "ok"},
		{ProbeStatusEgressBlocked, "egress_blocked"},
		{ProbeStatusUnreachable, "unreachable"},
		{ProbeStatusStartTLSUnavailable, "starttls_unavailable"},
		{ProbeStatusError, "error"},
	}
	for _, tc := range cases {
		if string(tc.got) != tc.want {
			t.Errorf("ProbeStatus %q != %q", tc.got, tc.want)
		}
	}
}

func TestNonWebProbeModelJSONRoundTrip(t *testing.T) {
	orig := ScanResult{
		ScanID:      "scan-nonweb-1",
		ProbeStatus: ProbeStatusOK,
		Transcript: ProtocolTranscript{
			TLS: &TLSTranscript{
				ProbeStatus:       ProbeStatusStartTLSUnavailable,
				NegotiatedVersion: "TLS 1.3",
			},
			SSH: &SSHTranscript{
				Banner:            "SSH-2.0-OpenSSH_9.9",
				NegotiatedKex:     "mlkem768x25519-sha256",
				NegotiatedHostKey: "ssh-ed25519",
			},
			IKEv2: &IKEv2Transcript{
				ResponderSPI:         "0102030405060708",
				EncryptionAlgorithms: []string{"AES_GCM_16_256", "AES_CBC_256"},
				PRFAlgorithms:        []string{"PRF_HMAC_SHA2_256"},
				IntegrityAlgorithms:  []string{"AUTH_HMAC_SHA2_256_128"},
				DHGroups:             []string{"CURVE25519", "ECP_256"},
			},
		},
	}

	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	var decoded ScanResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}

	if decoded.ProbeStatus != orig.ProbeStatus {
		t.Errorf("ScanResult.ProbeStatus = %q, want %q", decoded.ProbeStatus, orig.ProbeStatus)
	}
	if decoded.Transcript.TLS == nil || decoded.Transcript.TLS.ProbeStatus != ProbeStatusStartTLSUnavailable {
		t.Errorf("TLSTranscript.ProbeStatus = %+v, want %q", decoded.Transcript.TLS, ProbeStatusStartTLSUnavailable)
	}
	if decoded.Transcript.SSH == nil ||
		decoded.Transcript.SSH.NegotiatedKex != orig.Transcript.SSH.NegotiatedKex ||
		decoded.Transcript.SSH.NegotiatedHostKey != orig.Transcript.SSH.NegotiatedHostKey {
		t.Errorf("SSHTranscript round-trip mismatch: got %+v, want %+v", decoded.Transcript.SSH, orig.Transcript.SSH)
	}
	if decoded.Transcript.IKEv2 == nil ||
		!reflect.DeepEqual(decoded.Transcript.IKEv2.EncryptionAlgorithms, orig.Transcript.IKEv2.EncryptionAlgorithms) ||
		!reflect.DeepEqual(decoded.Transcript.IKEv2.PRFAlgorithms, orig.Transcript.IKEv2.PRFAlgorithms) ||
		!reflect.DeepEqual(decoded.Transcript.IKEv2.IntegrityAlgorithms, orig.Transcript.IKEv2.IntegrityAlgorithms) ||
		!reflect.DeepEqual(decoded.Transcript.IKEv2.DHGroups, orig.Transcript.IKEv2.DHGroups) {
		t.Errorf("IKEv2Transcript round-trip mismatch: got %+v, want %+v", decoded.Transcript.IKEv2, orig.Transcript.IKEv2)
	}
}

func TestNonWebProbeFieldsOmitEmpty(t *testing.T) {
	empty := ScanResult{
		ScanID: "scan-empty",
		Transcript: ProtocolTranscript{
			TLS:   &TLSTranscript{},
			SSH:   &SSHTranscript{},
			IKEv2: &IKEv2Transcript{},
		},
	}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	s := string(raw)
	for _, key := range []string{
		"probe_status",
		"negotiated_kex",
		"negotiated_host_key",
		"encryption_algorithms",
		"prf_algorithms",
		"integrity_algorithms",
		"dh_groups",
	} {
		if strings.Contains(s, key) {
			t.Errorf("expected %q to be omitted when empty, got %s", key, s)
		}
	}
}
