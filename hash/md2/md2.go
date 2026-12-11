// Package md2 implements the MD2 hash algorithm as defined in RFC 1319.
//
// Deprecated: MD2 was published in 1992 as as an Informational RFC.
// Since its publication, MD2 has been shown to not be collision-free,
// albeit successful collision attacks for properly implemented MD2 are not
// that damaging. Successful pre-image and second pre-image attacks against
// MD2 have been shown. MD2 is obsoleted by RFC 6149 and MUST NOT be used for
// security purposes. Only for compatibility or educational purposes.
package md2

import (
	"hash"

	rfc1319 "github.com/flily/go-ssl/hash/md2/rfc1319" //nolint:staticcheck
)

const (
	MD2OutputSize = 16
	MD2BlockSize  = 16
)

func New() hash.Hash {
	return rfc1319.New()
}

func Sum(data []byte) []byte {
	return rfc1319.Sum(data)
}
