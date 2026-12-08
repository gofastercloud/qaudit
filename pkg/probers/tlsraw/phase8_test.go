package tlsraw

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/andybalholm/brotli"
)

func TestPhase8CertCompressionZipBomb_ECH_STEK_MTLS_RPK(t *testing.T) {
	// 1. RFC 8879 valid brotli cert
	var brBuf bytes.Buffer
	bw := brotli.NewWriter(&brBuf)
	_, _ = bw.Write([]byte("valid-certificate-chain-payload"))
	_ = bw.Close()

	var msg []byte
	msg = binary.BigEndian.AppendUint16(msg, CertCompressBrotli)
	uncompLen := len("valid-certificate-chain-payload")
	msg = append(msg, byte(uncompLen>>16), byte(uncompLen>>8), byte(uncompLen))
	compLen := brBuf.Len()
	msg = append(msg, byte(compLen>>16), byte(compLen>>8), byte(compLen))
	msg = append(msg, brBuf.Bytes()...)

	out, alg, err := ParseCompressedCertificate(msg)
	if err != nil || alg != CertCompressBrotli || string(out) != "valid-certificate-chain-payload" {
		t.Fatalf("ParseCompressedCertificate valid failed: out=%q alg=%d err=%v", string(out), alg, err)
	}

	// 2. Zip-bomb: 1 KB brotli expanding to 16 MB MUST abort cleanly at 256 KiB with ErrCompressedCertBomb
	var bombBuf bytes.Buffer
	bwBomb := brotli.NewWriter(&bombBuf)
	_, _ = bwBomb.Write(make([]byte, 16<<20))
	_ = bwBomb.Close()

	var bombMsg []byte
	bombMsg = binary.BigEndian.AppendUint16(bombMsg, CertCompressBrotli)
	bombUncomp := 16 << 20
	bombMsg = append(bombMsg, byte(bombUncomp>>16), byte(bombUncomp>>8), byte(bombUncomp))
	bombComp := bombBuf.Len()
	bombMsg = append(bombMsg, byte(bombComp>>16), byte(bombComp>>8), byte(bombComp))
	bombMsg = append(bombMsg, bombBuf.Bytes()...)

	if _, _, err := ParseCompressedCertificate(bombMsg); err != ErrCompressedCertBomb {
		t.Fatalf("expected ErrCompressedCertBomb, got %v", err)
	}

	// 3. RFC 9849 ECH + Classical HPKE HNDL gap
	var echList []byte
	echList = binary.BigEndian.AppendUint16(echList, 10)
	echList = binary.BigEndian.AppendUint16(echList, 0xfe0d)
	echList = binary.BigEndian.AppendUint16(echList, 6)
	echList = append(echList, 1) // config_id
	echList = binary.BigEndian.AppendUint16(echList, HPKEKEMDHKEMX25519)
	echList = append(echList, 0, 0, 0)
	auds, err := ParseAndAuditECHConfigList(echList, true)
	if err != nil || len(auds) != 1 || !auds[0].ClassicalHNDLGap {
		t.Fatalf("expected ECH_CLASSICAL_HPKE_HNDL_GAP, got %+v err=%v", auds, err)
	}

	// 4. STEK all-zero detection
	stek, err := InspectTLS12TicketKeyName(make([]byte, 16))
	if err != nil || !stek.AllZero || !stek.LowEntropy {
		t.Fatalf("expected STEK AllZero/LowEntropy, got %+v", stek)
	}

	// 5. Unsolicited RPK detection
	if !IsUnsolicitedRawPublicKey(false, &ServerResponse{
		ExtensionData: map[uint16][]byte{ExtServerCertificateType: {CertTypeRawPublicKey}},
	}) {
		t.Fatalf("expected IsUnsolicitedRawPublicKey=true")
	}
}

func FuzzRFC8879CompressedCert(f *testing.F) {
	f.Add([]byte{0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x04, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseCompressedCertificate(data)
	})
}
