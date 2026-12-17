// Package md2 implements the MD2 hash algorithm as defined in RFC 1319.
// Codes are implemented based on the original C implementation
// by RSA Data Security, Inc.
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
	"slices"

	"github.com/flily/go-ssl/hash/md2/consts"
)

const (
	MD2OutputSize = consts.MD2OutputSize
	MD2BlockSize  = consts.MD2BlockSize
)

var (
	piSubstitution = consts.PiSubstitution
)

// MD2State represents the partial evaluation of checksum.
type MD2State struct {
	state    [48]byte
	checksum [16]byte
	count    int
	buffer   [16]byte
}

// NewMD2State initialize states.
func NewMD2State() *MD2State {
	s := &MD2State{}
	s.Reset()

	return s
}

// New returns a new hash.Hash computing the MD2 checksum.
func New() hash.Hash {
	return NewMD2State()
}

// Reset resets the MD2 state to its initial state.
func (s *MD2State) Reset() {
	s.count = 0
	clear(s.state[:])
	clear(s.checksum[:])
	clear(s.buffer[:])
}

// MD2Transform performs the core MD2 transformation on a 16-byte block.
func MD2Transform(x []byte, checksum []byte, block []byte) {
	copy(x[16:32], block[:])
	for i := range 16 {
		x[i+32] = x[i] ^ block[i]
	}

	t := 0
	for i := range 18 {
		for j := range 48 {
			x[j] ^= piSubstitution[t]
			t = int(x[j])
		}

		t = (t + i) & 0xff
	}

	t = int(checksum[15])
	for i := range 16 {
		checksum[i] ^= piSubstitution[block[i]^byte(t)]
		t = int(checksum[i])
	}

	clear(x[:])
}

// Update processes the input data and updates the MD2 state.
func (s *MD2State) Update(input []byte) {
	index := s.count
	s.count = (index + len(input)) & 0x0f

	start := 0
	if s.count%16 != 0 {
		// fill block
		blockRemain := MD2BlockSize - index

		if len(input) < blockRemain {
			copy(s.buffer[index:], input)
			return
		}

		copy(s.buffer[index:], input[:blockRemain])
		MD2Transform(s.state[:], s.checksum[:], s.buffer[:])
		start = blockRemain
	}

	length := len(input)
	for length-start >= MD2BlockSize {
		MD2Transform(s.state[:], s.checksum[:], input[start:start+MD2BlockSize])
		start += MD2BlockSize
	}

	if start < length {
		copy(s.buffer[:], input[start:])
	}
}

// Final completes the MD2 hash computation and returns the final digest.
func (s *MD2State) Final() {
	index := s.count
	padLen := 16 - index

	_ = slices.Replace(s.buffer[:], index, 16, byte(padLen))
	s.count = 0
	MD2Transform(s.state[:], s.checksum[:], s.buffer[:])

	s.Update(s.checksum[:])
}

func (s *MD2State) Digest() []byte {
	digest := make([]byte, MD2OutputSize)
	copy(digest, s.state[:])
	s.Reset()
	return digest
}

func (s *MD2State) Write(p []byte) (n int, err error) {
	s.Update(p)
	return len(p), nil
}

func (s *MD2State) Sum(b []byte) []byte {
	s.Final()
	digest := s.Digest()
	return append(b, digest...)
}

func (s *MD2State) Size() int {
	return MD2OutputSize
}

func (s *MD2State) BlockSize() int {
	return MD2BlockSize
}

// Sum returns the MD2 checksum of the input data.
func Sum(input []byte) []byte {
	s := NewMD2State()
	s.Update(input)

	s.Final()
	result := s.Digest()
	return result
}
