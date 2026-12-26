// Package md4 implements the MD4 hash algorithm as defined in RFC 1320.
//
// Deprecated: MD4 is cryptographically broken and should only be used where
// compatibility with legacy systems, not security, is the goal.
package md4

import (
	"hash"

	opt "github.com/flily/go-ssl/hash/md4/opt" //nolint:staticcheck
)

// New returns a new hash.Hash computing the MD4 checksum.
func New() hash.Hash {
	return opt.New()
}

// Sum returns the MD4 checksum of the data.
func Sum(data []byte) []byte {
	h := New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}
