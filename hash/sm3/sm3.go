package sm3

import (
	"hash"

	opt2 "github.com/flily/go-ssl/hash/sm3/opt2"
)

// New returns a new hash.Hash computing the SM3 checksum.
func New() hash.Hash {
	return opt2.NewSM3State()
}

// Sum returns the SM3 checksum of the given data.
func Sum(data []byte) []byte {
	return opt2.Sum(data)
}
