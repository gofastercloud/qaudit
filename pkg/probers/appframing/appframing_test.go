package appframing

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestAppFramingTDS7_MongoDB_OpenVPN_NTSKE(t *testing.T) {
	// 1. TDS 7.x PRELOGIN mock
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _, _ = ReadTDSPacket(c2)
		resp := BuildTDS7PreloginPacket(tdsEncryptNotSup)
		resp[0] = tdsPacketReply
		_, _ = c2.Write(resp)
	}()
	res, err := ProbeTDS7Prelogin(c1, time.Second)
	_ = c1.Close()
	if err != nil || !res.CleartextPermitted || res.EncryptionFlag != tdsEncryptNotSup {
		t.Fatalf("unexpected TDS7 result: %+v err=%v", res, err)
	}

	// 2. OpenVPN unprotected vs silent drop
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := srv.ReadFrom(buf)
		if err != nil || n < 14 {
			return
		}
		reply := make([]byte, 14)
		reply[0] = openVPNHardResetServerV2 << 3
		copy(reply[1:9], []byte("SRV-SESS"))
		_, _ = srv.WriteTo(reply, addr)
	}()

	cli, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ovpn, err := ProbeOpenVPNUDP(cli, srv.LocalAddr(), time.Second)
	if err != nil || ovpn.FindingCode != "OPENVPN_CONTROL_CHANNEL_UNPROTECTED" {
		t.Fatalf("expected OPENVPN_CONTROL_CHANNEL_UNPROTECTED, got %+v err=%v", ovpn, err)
	}

	if MandatoryALPN(ProtoNTSKE) != "ntske/1" || MandatoryALPN(ProtoDoQ) != "doq" || MandatoryALPN(ProtoSMBQUIC) != "smb" {
		t.Fatalf("unexpected ALPN constants")
	}
}

func FuzzTDS7PreloginTLSStream(f *testing.F) {
	f.Add(BuildTDS7PreloginPacket(tdsEncryptOn))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ReadTDSPacket(bytes.NewReader(data))
		_ = parseTDS7EncryptionOption(data)
		var b [8]byte
		copy(b[:], data)
		_ = binary.BigEndian.Uint16(b[0:2])
	})
}

func FuzzOpenVPNControlChannel(f *testing.F) {
	f.Add(BuildOpenVPNHardResetClientV2([8]byte{1, 2, 3, 4, 5, 6, 7, 8}))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseOpenVPNControlPacket(data)
	})
}
