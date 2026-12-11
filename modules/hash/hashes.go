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
	"github.com/flily/go-ssl/modules/hash/sm3"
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
	BLAKE2XS
	BLAKE2B
	BLAKE2XB
	SM3
)

var algorithmInfo = map[Algorithm]Info{
	MD2: {
		Name:      "MD2",
		Usage:     UsageUnkeyedHash,
		BlockSize: 64,
		NewHash:   hashWrapForStandard(md2.New),
	},
	MD4: {
		Name:       "MD4",
		Usage:      UsageUnkeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(16),
		NewHash:    hashWrapForStandard(md4.New),
	},
	MD5: {
		Name:       "MD5",
		Usage:      UsageUnkeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(16),
		NewHash:    hashWrapForStandard(md5.New),
	},
	SHA1: {
		Name:       "SHA-1",
		Usage:      UsageUnkeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(20),
		NewHash:    hashWrapForStandard(sha1.New),
	},
	SHA224: {
		Name:       "SHA-224",
		Usage:      UsageUnkeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(28),
		NewHash:    hashWrapForStandard(sha256.New224),
	},
	SHA256: {
		Name:       "SHA-256",
		Usage:      UsageUnkeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(32),
		NewHash:    hashWrapForStandard(sha256.New),
	},
	SHA384: {
		Name:       "SHA-384",
		Usage:      UsageUnkeyedHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(48),
		NewHash:    hashWrapForStandard(sha512.New384),
	},
	SHA512: {
		Name:       "SHA-512",
		Usage:      UsageUnkeyedHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(64),
		NewHash:    hashWrapForStandard(sha512.New),
	},
	SHA512_224: {
		Name:       "SHA-512/224",
		Usage:      UsageUnkeyedHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(28),
		NewHash:    hashWrapForStandard(sha512.New512_224),
	},
	SHA512_256: {
		Name:       "SHA-512/256",
		Usage:      UsageUnkeyedHash,
		BlockSize:  128,
		OutputSize: NewFixedRange(32),
		NewHash:    hashWrapForStandard(sha512.New512_256),
	},
	SHA3_224: {
		Name:       "SHA3-224",
		Usage:      UsageUnkeyedHash,
		BlockSize:  144,
		OutputSize: NewFixedRange(28),
		NewHash:    hashWrapForStandard(sha3.New224),
	},
	SHA3_256: {
		Name:       "SHA3-256",
		Usage:      UsageHash,
		BlockSize:  136,
		OutputSize: NewFixedRange(32),
		NewHash:    hashWrapForStandard(sha3.New256),
	},
	SHA3_384: {
		Name:       "SHA3-384",
		Usage:      UsageUnkeyedHash,
		BlockSize:  104,
		OutputSize: NewFixedRange(48),
		NewHash:    hashWrapForStandard(sha3.New384),
	},
	SHA3_512: {
		Name:       "SHA3-512",
		Usage:      UsageUnkeyedHash,
		BlockSize:  72,
		OutputSize: NewFixedRange(64),
		NewHash:    hashWrapForStandard(sha3.New512),
	},
	SHAKE128: {
		Name:       "SHAKE-128",
		Usage:      UsageUnkeyedXOF,
		BlockSize:  168,
		OutputSize: NewRangeAtLeast(1),
		NewXOF:     xofWrapForStandard(sha3.NewSHAKE128),
	},
	SHAKE256: {
		Name:       "SHAKE-256",
		Usage:      UsageUnkeyedXOF,
		BlockSize:  136,
		OutputSize: NewRangeAtLeast(1),
		NewXOF:     xofWrapForStandard(sha3.NewSHAKE256),
	},
	BLAKE2S_128: {
		Name:       "BLAKE2S-128",
		Usage:      UsageKeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(16),
		NewHash:    hashWrapForFixedLengthKeyed(blake2s.New128),
	},
	BLAKE2S_256: {
		Name:       "BLAKE2S-256",
		Usage:      UsageUnkeyedHash | UsageKeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(32),
		NewHash:    hashWrapForFixedLengthKeyed(blake2s.New256),
	},
	BLAKE2XS: {
		Name:       "BLAKE2XS",
		Usage:      UsageUnkeyedXOF | UsageKeyedXOF,
		BlockSize:  64,
		OutputSize: NewRange(1, 0xfffe),
		NewXOF:     newBlake2xsXOF,
	},
	BLAKE2B: {
		Name:       "BLAKE2B",
		Usage:      UsageUnkeyedHash | UsageKeyedHash,
		BlockSize:  128,
		OutputSize: NewRange(1, 64),
		NewHash:    blake2b.New,
	},
	BLAKE2XB: {
		Name:       "BLAKE2XB",
		Usage:      UsageUnkeyedXOF | UsageKeyedXOF,
		BlockSize:  128,
		OutputSize: NewRange(1, 0xfffffffe),
		NewXOF:     newBlake2xbXOF,
	},
	SM3: {
		Name:       "SM3",
		Usage:      UsageUnkeyedHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(32),
		NewHash:    hashWrapForStandard(sm3.New),
	},
}
