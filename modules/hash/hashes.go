package hash

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/md4" //nolint:staticcheck

	"github.com/flily/go-ssl/modules/hash/md2" //nolint:staticcheck
)

const (
	Invalid Algorithm = iota
	MD2
	MD4
	MD5
	SHA1
	SHA224
	SHA256
	SHA384
	SHA512
	SHA512_224
	SHA512_256
	SHA3_224
	SHA3_256
	SHA3_384
	SHA3_512
	SHAKE128
	SHAKE256
	BLAKE2S_128
	BLAKE2S_256
	BLAKE2B
)

var algorithmInfo = map[Algorithm]Info{
	MD2: {
		Name:       "MD2",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(16),
		New:        md2.New,
	},
	MD4: {
		Name:       "MD4",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(16),
		New:        md4.New,
	},
	MD5: {
		Name:       "MD5",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(16),
		New:        md5.New,
	},
	SHA1: {
		Name:       "SHA-1",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(20),
		New:        sha1.New,
	},
	SHA224: {
		Name:       "SHA-224",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(28),
		New:        sha256.New224,
	},
	SHA256: {
		Name:       "SHA-256",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(32),
		New:        sha256.New,
	},
	SHA384: {
		Name:       "SHA-384",
		Usage:      UsageHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(48),
		New:        sha512.New384,
	},
	SHA512: {
		Name:       "SHA-512",
		Usage:      UsageHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(64),
		New:        sha512.New,
	},
	SHA512_224: {
		Name:       "SHA-512/224",
		Usage:      UsageHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(28),
		New:        sha512.New512_224,
	},
	SHA512_256: {
		Name:       "SHA-512/256",
		Usage:      UsageHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(32),
		New:        sha512.New512_256,
	},
	SHA3_224: {
		Name:       "SHA3-224",
		Usage:      UsageHash,
		BlockSize:  144,
		OutputSize: NewFixedRange(28),
		New:        hashWrap(sha3.New224),
	},
	SHA3_256: {
		Name:       "SHA3-256",
		Usage:      UsageHash,
		BlockSize:  136,
		OutputSize: NewFixedRange(32),
		New:        hashWrap(sha3.New256),
	},
	SHA3_384: {
		Name:       "SHA3-384",
		Usage:      UsageHash,
		BlockSize:  104,
		OutputSize: NewFixedRange(48),
		New:        hashWrap(sha3.New384),
	},
	SHA3_512: {
		Name:       "SHA3-512",
		Usage:      UsageHash,
		BlockSize:  72,
		OutputSize: NewFixedRange(64),
		New:        hashWrap(sha3.New512),
	},
	SHAKE128: {
		Name:       "SHAKE-128",
		Usage:      UsageXOF,
		BlockSize:  168,
		OutputSize: NewUnlimitedRange(),
		NewXOF:     xofWrap(sha3.NewSHAKE128),
	},
	SHAKE256: {
		Name:       "SHAKE-256",
		Usage:      UsageXOF,
		BlockSize:  136,
		OutputSize: NewUnlimitedRange(),
		NewXOF:     xofWrap(sha3.NewSHAKE256),
	},
	BLAKE2S_128: {
		Name:       "BLAKE2S-128",
		Usage:      UsageFixedLengthHash | UsageKeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(32),
		New:        blakeKeyedHashAsNormal(blake2s.New128),
		NewKeyed:   blakeKeyedHashWithSize(blake2s.New128),
	},
	BLAKE2S_256: {
		Name:       "BLAKE2S-256",
		Usage:      UsageFixedLengthHash | UsageKeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(32),
		New:        blakeKeyedHashAsNormal(blake2s.New256),
		NewKeyed:   blakeKeyedHashWithSize(blake2s.New256),
	},
	BLAKE2B: {
		Name:        "BLAKE2B",
		Usage:       UsageFixedLengthHash | UsageVariableLengthHash | UsageKeyedHash,
		BlockSize:   128,
		OutputSize:  NewRange(1, 64),
		NewVariable: blakeVariableWrap(blake2b.New),
		NewKeyed:    blake2b.New,
	},
}
