package iobuf

import (
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/mlkem"
	"crypto/rand"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultKeyRingSize is the NFR-PERF-05 target slot count for pre-computed shares.
	DefaultKeyRingSize = 4096

	X25519PublicKeySize          = 32
	P256PublicKeySize            = 65
	P384PublicKeySize            = 97
	MLKEM768EncapKeySize         = mlkem.EncapsulationKeySize768  // 1184
	MLKEM1024EncapKeySize        = mlkem.EncapsulationKeySize1024 // 1568
	X25519MLKEM768ShareSize      = MLKEM768EncapKeySize + X25519PublicKeySize   // 1216
	SecP256r1MLKEM768ShareSize   = P256PublicKeySize + MLKEM768EncapKeySize      // 1249
	SecP384r1MLKEM1024ShareSize  = P384PublicKeySize + MLKEM1024EncapKeySize     // 1665
)

// KeySlot holds pre-generated ephemeral public key-shares and RFC 10024 hybrid shares.
type KeySlot struct {
	X25519Pub               [X25519PublicKeySize]byte
	P256Pub                 [P256PublicKeySize]byte
	P384Pub                 [P384PublicKeySize]byte
	MLKEM768EK              [MLKEM768EncapKeySize]byte
	MLKEM1024EK             [MLKEM1024EncapKeySize]byte
	X25519MLKEM768Share     [X25519MLKEM768ShareSize]byte
	SecP256r1MLKEM768Share  [SecP256r1MLKEM768ShareSize]byte
	SecP384r1MLKEM1024Share [SecP384r1MLKEM1024ShareSize]byte

	// Ephemeral secrets kept only for optional verification / zeroing on Close.
	x25519Priv    [32]byte
	mlkem768Seed  [mlkem.SeedSize]byte
	mlkem1024Seed [mlkem.SeedSize]byte
}

// Erase zeros all ephemeral secret bytes inside the KeySlot.
func (ks *KeySlot) Erase() {
	clear(ks.x25519Priv[:])
	clear(ks.mlkem768Seed[:])
	clear(ks.mlkem1024Seed[:])
}

func generateKeySlot(dst *KeySlot) error {
	var xPriv, p256Priv, p384Priv *ecdh.PrivateKey
	var dk768 *mlkem.DecapsulationKey768
	var dk1024 *mlkem.DecapsulationKey1024
	var genErr error
	fips140.WithoutEnforcement(func() {
		xPriv, genErr = ecdh.X25519().GenerateKey(rand.Reader)
		if genErr != nil {
			return
		}
		p256Priv, genErr = ecdh.P256().GenerateKey(rand.Reader)
		if genErr != nil {
			return
		}
		p384Priv, genErr = ecdh.P384().GenerateKey(rand.Reader)
		if genErr != nil {
			return
		}
		dk768, genErr = mlkem.GenerateKey768()
		if genErr != nil {
			return
		}
		dk1024, genErr = mlkem.GenerateKey1024()
	})
	if genErr != nil {
		return genErr
	}

	copy(dst.x25519Priv[:], xPriv.Bytes())
	copy(dst.mlkem768Seed[:], dk768.Bytes())
	copy(dst.mlkem1024Seed[:], dk1024.Bytes())

	copy(dst.X25519Pub[:], xPriv.PublicKey().Bytes())
	copy(dst.P256Pub[:], p256Priv.PublicKey().Bytes())
	copy(dst.P384Pub[:], p384Priv.PublicKey().Bytes())
	copy(dst.MLKEM768EK[:], dk768.EncapsulationKey().Bytes())
	copy(dst.MLKEM1024EK[:], dk1024.EncapsulationKey().Bytes())

	// RFC 10024 exact concatenation order:
	// 0x11EC X25519MLKEM768: ML-KEM-768 ek (1184B) || X25519 pub (32B)
	copy(dst.X25519MLKEM768Share[:MLKEM768EncapKeySize], dst.MLKEM768EK[:])
	copy(dst.X25519MLKEM768Share[MLKEM768EncapKeySize:], dst.X25519Pub[:])

	// 0x11EB SecP256r1MLKEM768: P-256 pub (65B) || ML-KEM-768 ek (1184B)
	copy(dst.SecP256r1MLKEM768Share[:P256PublicKeySize], dst.P256Pub[:])
	copy(dst.SecP256r1MLKEM768Share[P256PublicKeySize:], dst.MLKEM768EK[:])

	// 0x11ED SecP384r1MLKEM1024: P-384 pub (97B) || ML-KEM-1024 ek (1568B)
	copy(dst.SecP384r1MLKEM1024Share[:P384PublicKeySize], dst.P384Pub[:])
	copy(dst.SecP384r1MLKEM1024Share[P384PublicKeySize:], dst.MLKEM1024EK[:])

	return nil
}

// KeyRing is a rotating ring buffer of pre-computed ephemeral PQC/ECDH key-shares.
// Next() is lock-free and allocation-free.
type KeyRing struct {
	slots    []KeySlot
	ready    atomic.Uint64
	cursor   atomic.Uint64
	stopCh   chan struct{}
	doneCh   chan struct{}
	readyCh  chan struct{}
	closeOnce sync.Once
}

// NewKeyRing creates a rotating KeyRing of size slots (defaults to 4096 if <= 0).
// An initial seed batch is generated synchronously and remaining slots + continuous
// rotation run in the background until Close() is called.
func NewKeyRing(size int, rotateInterval time.Duration) (*KeyRing, error) {
	if size <= 0 {
		size = DefaultKeyRingSize
	}
	if rotateInterval <= 0 {
		rotateInterval = 250 * time.Millisecond
	}

	kr := &KeyRing{
		slots:   make([]KeySlot, size),
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
		readyCh: make(chan struct{}),
	}

	// Synchronously populate initial seed slots so Next() is immediately usable.
	seedCount := min(size, 64)
	for i := 0; i < seedCount; i++ {
		if err := generateKeySlot(&kr.slots[i]); err != nil {
			return nil, err
		}
	}
	kr.ready.Store(uint64(seedCount))

	go kr.backgroundLoop(seedCount, size, rotateInterval)
	return kr, nil
}

func (kr *KeyRing) backgroundLoop(seedCount, size int, rotateInterval time.Duration) {
	defer close(kr.doneCh)

	// Finish filling any remaining slots up to size.
	for i := seedCount; i < size; i++ {
		select {
		case <-kr.stopCh:
			close(kr.readyCh)
			return
		default:
		}
		if err := generateKeySlot(&kr.slots[i]); err == nil {
			kr.ready.Store(uint64(i + 1))
		}
	}
	close(kr.readyCh)

	ticker := time.NewTicker(rotateInterval)
	defer ticker.Stop()

	rotIdx := 0
	var tmp KeySlot
	for {
		select {
		case <-kr.stopCh:
			tmp.Erase()
			return
		case <-ticker.C:
			// Rotate a small batch each tick while keeping Next() lock-free.
			for b := 0; b < 8; b++ {
				if err := generateKeySlot(&tmp); err != nil {
					break
				}
				slot := &kr.slots[rotIdx]
				*slot = tmp
				rotIdx = (rotIdx + 1) % size
			}
			tmp.Erase()
		}
	}
}

// WaitReady blocks until all slots in the ring have been populated or Close is called.
func (kr *KeyRing) WaitReady() {
	<-kr.readyCh
}

// Next returns a pointer to the next pre-computed KeySlot with zero allocations.
func (kr *KeyRing) Next() *KeySlot {
	n := kr.ready.Load()
	if n == 0 {
		return &kr.slots[0]
	}
	idx := (kr.cursor.Add(1) - 1) % n
	return &kr.slots[idx]
}

// Size returns the configured total ring capacity.
func (kr *KeyRing) Size() int {
	return len(kr.slots)
}

// ReadyCount returns the number of initialized slots currently in rotation.
func (kr *KeyRing) ReadyCount() int {
	return int(kr.ready.Load())
}

// Close stops background rotation and erases all ephemeral secret material.
func (kr *KeyRing) Close() {
	if kr == nil {
		return
	}
	kr.closeOnce.Do(func() {
		close(kr.stopCh)
		<-kr.doneCh
		for i := range kr.slots {
			kr.slots[i].Erase()
		}
	})
}
