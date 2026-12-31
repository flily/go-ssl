// Package md5 implements the MD5 hash algorithm as defined in RFC 1321.
//
// MD5 is cryptographically broken and should not be used for secure applications.
package md5

import (
	"hash"

	opt "github.com/flily/go-ssl/hash/md5/opt"
)

// New returns a new hash.Hash computing the MD5 checksum.
func New() hash.Hash {
	return opt.NewMD5Context()
}

// Sum returns the MD5 checksum of the data.
func Sum(data []byte) []byte {
	r := opt.Sum(data)
	return r[:]
}
