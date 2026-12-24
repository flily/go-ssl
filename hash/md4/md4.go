package md4

import (
	"hash"

	opt1 "github.com/flily/go-ssl/hash/md4/opt1" //nolint:staticcheck
)

func New() hash.Hash {
	return opt1.New()
}

func Sum(data []byte) []byte {
	h := New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}
