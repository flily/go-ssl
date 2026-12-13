package digest

import (
	"github.com/flily/go-ssl/hash"
)

var algorithmMap = map[string]hash.Algorithm{
	"md2":         hash.MD2,
	"md4":         hash.MD4,
	"md5":         hash.MD5,
	"sha1":        hash.SHA1,
	"sha224":      hash.SHA224,
	"sha256":      hash.SHA256,
	"sha384":      hash.SHA384,
	"sha512":      hash.SHA512,
	"sha512-224":  hash.SHA512_224,
	"sha512-256":  hash.SHA512_256,
	"sha3-224":    hash.SHA3_224,
	"sha3-256":    hash.SHA3_256,
	"sha3-384":    hash.SHA3_384,
	"sha3-512":    hash.SHA3_512,
	"shake128":    hash.SHAKE128,
	"shake256":    hash.SHAKE256,
	"blake2s-128": hash.BLAKE2S_128,
	"blake2s-256": hash.BLAKE2S_256,
	"blake2b":     hash.BLAKE2B,
	"sm3":         hash.SM3,
}
