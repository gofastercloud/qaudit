package lab

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"time"
)

func (l *Lab) startSSHBastionPQC(ctx context.Context, bindAddr string) (uint16, error) {
	kexInit := buildSSHKexInitPacket(
		"mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,kex-strict-s-v00@openssh.com",
		"ssh-ed25519",
		"aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"none",
	)
	return l.serveSSH(ctx, bindAddr, "SSH-2.0-OpenSSH_9.9p1\r\n", kexInit)
}

func (l *Lab) startSSHBastionClassical(ctx context.Context, bindAddr string) (uint16, error) {
	kexInit := buildSSHKexInitPacket(
		"diffie-hellman-group14-sha256,diffie-hellman-group14-sha1",
		"ssh-rsa,rsa-sha2-256",
		"chacha20-poly1305@openssh.com,aes128-ctr",
		"hmac-sha1",
		"none",
	)
	return l.serveSSH(ctx, bindAddr, "SSH-2.0-OpenSSH_8.9p1\r\n", kexInit)
}

func (l *Lab) serveSSH(ctx context.Context, bindAddr, banner string, kexPacket []byte) (uint16, error) {
	return l.serveTCP(ctx, bindAddr, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.WriteString(c, banner)
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		_, _ = c.Write(kexPacket)
	})
}

func buildSSHKexInitPacket(kex, hostKey, enc, mac, comp string) []byte {
	var payload []byte
	payload = append(payload, 20) // SSH_MSG_KEXINIT
	var cookie [16]byte
	_, _ = rand.Read(cookie[:])
	payload = append(payload, cookie[:]...)

	writeNameList := func(s string) {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
		payload = append(payload, s...)
	}
	writeNameList(kex)
	writeNameList(hostKey)
	writeNameList(enc)
	writeNameList(enc)
	writeNameList(mac)
	writeNameList(mac)
	writeNameList(comp)
	writeNameList(comp)
	writeNameList("")
	writeNameList("")
	payload = append(payload, 0x00)                     // first_kex_packet_follows = false
	payload = binary.BigEndian.AppendUint32(payload, 0) // reserved

	// SSH binary packet framing: 4-byte length + 1-byte padding_len + payload + padding.
	const blockSize = 8
	padLen := blockSize - ((5 + len(payload)) % blockSize)
	if padLen < 4 {
		padLen += blockSize
	}
	packetLen := 1 + len(payload) + padLen
	pkt := make([]byte, 4+packetLen)
	binary.BigEndian.PutUint32(pkt[0:4], uint32(packetLen))
	pkt[4] = byte(padLen)
	copy(pkt[5:], payload)
	return pkt
}
