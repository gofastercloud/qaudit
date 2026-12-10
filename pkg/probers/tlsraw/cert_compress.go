package tlsraw

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const (
	HandshakeCompressedCertificate uint8  = 25
	ExtCompressCertificate         uint16 = 0x001B

	CertCompressZlib   uint16 = 1
	CertCompressBrotli uint16 = 2
	CertCompressZstd   uint16 = 3
)

var (
	ErrCompressedCertBomb    = errors.New("tlsraw: RFC 8879 compressed certificate exceeded 256 KiB bound")
	ErrCompressedCertInvalid = errors.New("tlsraw: invalid RFC 8879 compressed certificate")
)

// ParseCompressedCertificate decodes an RFC 8879 CompressedCertificate handshake
// payload (excluding the 4-byte handshake header) using a strictly bounded streaming
// decompressor capped at min(uncompressed_length, MaxCertChainBytes=256 KiB).
func ParseCompressedCertificate(body []byte) ([]byte, uint16, error) {
	if len(body) < 8 {
		return nil, 0, ErrCompressedCertInvalid
	}
	alg := binary.BigEndian.Uint16(body[0:2])
	uncompLen := int(body[2])<<16 | int(body[3])<<8 | int(body[4])
	compLen := int(body[5])<<16 | int(body[6])<<8 | int(body[7])

	if uncompLen <= 0 || uncompLen > MaxCertChainBytes {
		return nil, alg, ErrCompressedCertBomb
	}
	if compLen <= 0 || 8+compLen > len(body) {
		return nil, alg, ErrCompressedCertInvalid
	}
	compData := body[8 : 8+compLen]

	var reader io.Reader
	var closer io.Closer
	switch alg {
	case CertCompressZlib:
		zr, err := zlib.NewReader(bytes.NewReader(compData))
		if err != nil {
			return nil, alg, err
		}
		reader = zr
		closer = zr
	case CertCompressBrotli:
		reader = brotli.NewReader(bytes.NewReader(compData))
	case CertCompressZstd:
		zr, err := zstd.NewReader(bytes.NewReader(compData), zstd.WithDecoderMaxMemory(4<<20))
		if err != nil {
			return nil, alg, err
		}
		reader = zr
		closer = &zstdCloser{zr}
	default:
		return nil, alg, fmt.Errorf("%w: unknown algorithm %d", ErrCompressedCertInvalid, alg)
	}
	if closer != nil {
		defer closer.Close()
	}

	limit := min(uncompLen, MaxCertChainBytes)
	out, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil {
		return nil, alg, err
	}
	if len(out) > limit || len(out) != uncompLen {
		return nil, alg, ErrCompressedCertBomb
	}
	return out, alg, nil
}

type zstdCloser struct{ d *zstd.Decoder }

func (z *zstdCloser) Close() error { z.d.Close(); return nil }
