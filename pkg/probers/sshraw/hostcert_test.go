package sshraw

import (
	"encoding/binary"
	"testing"
	"time"
)

func buildMockSSHCert(certType uint32, principal string, validAfter, validBefore uint64, caKeyType string) []byte {
	var buf []byte
	ws := func(b []byte) {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
		buf = append(buf, b...)
	}
	ws([]byte("ssh-ed25519-cert-v01@openssh.com"))
	ws([]byte("nonce123"))
	ws([]byte("host-pubkey"))
	buf = binary.BigEndian.AppendUint64(buf, 1) // serial
	buf = binary.BigEndian.AppendUint32(buf, certType)
	ws([]byte("host-cert-id"))

	var pBlob []byte
	pBlob = binary.BigEndian.AppendUint32(pBlob, uint32(len(principal)))
	pBlob = append(pBlob, principal...)
	ws(pBlob)

	buf = binary.BigEndian.AppendUint64(buf, validAfter)
	buf = binary.BigEndian.AppendUint64(buf, validBefore)
	ws(nil) // critical_options
	ws(nil) // extensions
	ws(nil) // reserved

	var caBlob []byte
	caBlob = binary.BigEndian.AppendUint32(caBlob, uint32(len(caKeyType)))
	caBlob = append(caBlob, caKeyType...)
	caBlob = binary.BigEndian.AppendUint32(caBlob, 4)
	caBlob = append(caBlob, 1, 2, 3, 4)
	ws(caBlob)
	ws([]byte("sig"))
	return buf
}

func TestSSHCertV01Validation(t *testing.T) {
	now := time.Unix(1796800000, 0)
	validCert := buildMockSSHCert(SSH2CertTypeHost, "bastion.example.com", uint64(now.Unix()-3600), uint64(now.Unix()+3600), "ssh-ed25519")
	aud, err := InspectHostKeyOrCert(validCert, "bastion.example.com", now)
	if err != nil || !aud.IsCertificate || len(aud.Violations) != 0 {
		t.Fatalf("expected valid SSH host cert, got %+v err=%v", aud, err)
	}

	badCert := buildMockSSHCert(1, "other.example.com", uint64(now.Unix()+100), uint64(now.Unix()+200), "ssh-rsa")
	badAud, err := InspectHostKeyOrCert(badCert, "bastion.example.com", now)
	if err != nil || len(badAud.Violations) < 4 {
		t.Fatalf("expected 4 SSH cert violations (type, principal, validity, weak CA), got %+v", badAud)
	}
}

func FuzzSSHCertV01Parser(f *testing.F) {
	f.Add(buildMockSSHCert(SSH2CertTypeHost, "h", 1, 9999999999, "ssh-ed25519"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = InspectHostKeyOrCert(data, "h", time.Unix(100, 0))
	})
}

func TestSSHPreAuthExtInfoParseAndWrap(t *testing.T) {
	shared := make([]byte, 32)
	shared[0] = 0x11
	h := make([]byte, 32)
	h[0] = 0x22
	pkt, err := WrapEXTInfoPacketForTest(shared, h, "aes256-gcm@openssh.com", "rsa-sha2-512,ssh-rsa,ssh-mldsa44-ed25519")
	if err != nil || len(pkt) < 20 {
		t.Fatalf("WrapEXTInfoPacketForTest failed: len=%d err=%v", len(pkt), err)
	}
	var p []byte
	p = append(p, sshMsgExtInfo)
	p = binary.BigEndian.AppendUint32(p, 1)
	ws := func(s string) {
		p = binary.BigEndian.AppendUint32(p, uint32(len(s)))
		p = append(p, s...)
	}
	ws("server-sig-algs")
	ws("rsa-sha2-512,ssh-rsa,ssh-mldsa44-ed25519")
	all, weak, pqc, err := ParseExtInfoPayload(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || len(weak) != 1 || weak[0] != "ssh-rsa" || len(pqc) != 1 || pqc[0] != "ssh-mldsa44-ed25519" {
		t.Fatalf("unexpected ParseExtInfoPayload result: all=%v weak=%v pqc=%v", all, weak, pqc)
	}
}
