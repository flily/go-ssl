// Package md4 implements the MD4 hash algorithm as defined in RFC 1320.
//
// Deprecated: MD4 is cryptographically broken and should only be used where
// compatibility with legacy systems, not security, is the goal.
package md4

import (
	"encoding/binary"
	"hash"

	"github.com/flily/go-ssl/hash/md4/consts"
)

const (
	S11, S12, S13, S14 = consts.S11, consts.S12, consts.S13, consts.S14
	S21, S22, S23, S24 = consts.S21, consts.S22, consts.S23, consts.S24
	S31, S32, S33, S34 = consts.S31, consts.S32, consts.S33, consts.S34

	MD4OutputSize = consts.MD4OutputSize
	MD4BlockSize  = consts.MD4BlockSize
)

func RotateLeft(x uint32, n uint32) uint32 {
	return (x << n) | (x >> (32 - n))
}

func FF(a, b, c, d, x, s uint32) uint32 {
	// a += ((b & c) | (^b & d)) + x
	return RotateLeft((a+x)+(d^(b&(c^d))), s)
}

func GG(a, b, c, d, x, s uint32) uint32 {
	// a += ((b & c) | (b & d) | (c & d)) + x + 0x5a827999
	return RotateLeft((a+x+consts.ConstVGG)+((c&d)^((c^d)&b)), s)
}

func HH(a, b, c, d, x, s uint32) uint32 {
	// a += (b ^ c ^ d) + x + 0x6ed9eba1
	return RotateLeft((a+x+consts.ConstVHH)+(b^(c^d)), s)
}

func Encode(output []byte, input []uint32) {
	var i, j int

	for i, j = 0, 0; j < len(input)*4; i, j = i+1, j+4 {
		output[j+0] = byte((input[i] >> 0) & 0xff)
		output[j+1] = byte((input[i] >> 8) & 0xff)
		output[j+2] = byte((input[i] >> 16) & 0xff)
		output[j+3] = byte((input[i] >> 24) & 0xff)
	}
}

// MD4Transform performs the MD4 transformation on blocks of data.
// MD4Transform is optimized for processing multiple blocks efficiently.
func MD4Transform(state *[4]uint32, block []byte) {
	s1, s2, s3, s4 := state[0], state[1], state[2], state[3]

	length := len(block)
	for start := 0; start+MD4BlockSize <= length; start += MD4BlockSize {
		a, b, c, d := s1, s2, s3, s4

		z := block[start : start+MD4BlockSize]
		x := [16]uint32{
			binary.LittleEndian.Uint32(z[0:]),
			binary.LittleEndian.Uint32(z[4:]),
			binary.LittleEndian.Uint32(z[8:]),
			binary.LittleEndian.Uint32(z[12:]),
			binary.LittleEndian.Uint32(z[16:]),
			binary.LittleEndian.Uint32(z[20:]),
			binary.LittleEndian.Uint32(z[24:]),
			binary.LittleEndian.Uint32(z[28:]),
			binary.LittleEndian.Uint32(z[32:]),
			binary.LittleEndian.Uint32(z[36:]),
			binary.LittleEndian.Uint32(z[40:]),
			binary.LittleEndian.Uint32(z[44:]),
			binary.LittleEndian.Uint32(z[48:]),
			binary.LittleEndian.Uint32(z[52:]),
			binary.LittleEndian.Uint32(z[56:]),
			binary.LittleEndian.Uint32(z[60:]),
		}

		/* Round 1 */
		a = FF(a, b, c, d, x[0], S11)  // 1
		d = FF(d, a, b, c, x[1], S12)  // 2
		c = FF(c, d, a, b, x[2], S13)  // 3
		b = FF(b, c, d, a, x[3], S14)  // 4
		a = FF(a, b, c, d, x[4], S11)  // 5
		d = FF(d, a, b, c, x[5], S12)  // 6
		c = FF(c, d, a, b, x[6], S13)  // 7
		b = FF(b, c, d, a, x[7], S14)  // 8
		a = FF(a, b, c, d, x[8], S11)  // 9
		d = FF(d, a, b, c, x[9], S12)  // 10
		c = FF(c, d, a, b, x[10], S13) // 11
		b = FF(b, c, d, a, x[11], S14) // 12
		a = FF(a, b, c, d, x[12], S11) // 13
		d = FF(d, a, b, c, x[13], S12) // 14
		c = FF(c, d, a, b, x[14], S13) // 15
		b = FF(b, c, d, a, x[15], S14) // 16

		/* Round 2 */
		a = GG(a, b, c, d, x[0], S21)  // 17
		d = GG(d, a, b, c, x[4], S22)  // 18
		c = GG(c, d, a, b, x[8], S23)  // 19
		b = GG(b, c, d, a, x[12], S24) // 20
		a = GG(a, b, c, d, x[1], S21)  // 21
		d = GG(d, a, b, c, x[5], S22)  // 22
		c = GG(c, d, a, b, x[9], S23)  // 23
		b = GG(b, c, d, a, x[13], S24) // 24
		a = GG(a, b, c, d, x[2], S21)  // 25
		d = GG(d, a, b, c, x[6], S22)  // 26
		c = GG(c, d, a, b, x[10], S23) // 27
		b = GG(b, c, d, a, x[14], S24) // 28
		a = GG(a, b, c, d, x[3], S21)  // 29
		d = GG(d, a, b, c, x[7], S22)  // 30
		c = GG(c, d, a, b, x[11], S23) // 31
		b = GG(b, c, d, a, x[15], S24) // 32

		/* Round 3 */
		a = HH(a, b, c, d, x[0], S31)  // 33
		d = HH(d, a, b, c, x[8], S32)  // 34
		c = HH(c, d, a, b, x[4], S33)  // 35
		b = HH(b, c, d, a, x[12], S34) // 36
		a = HH(a, b, c, d, x[2], S31)  // 37
		d = HH(d, a, b, c, x[10], S32) // 38
		c = HH(c, d, a, b, x[6], S33)  // 39
		b = HH(b, c, d, a, x[14], S34) // 40
		a = HH(a, b, c, d, x[1], S31)  // 41
		d = HH(d, a, b, c, x[9], S32)  // 42
		c = HH(c, d, a, b, x[5], S33)  // 43
		b = HH(b, c, d, a, x[13], S34) // 44
		a = HH(a, b, c, d, x[3], S31)  // 45
		d = HH(d, a, b, c, x[11], S32) // 46
		c = HH(c, d, a, b, x[7], S33)  // 47
		b = HH(b, c, d, a, x[15], S34) // 48

		s1 += a
		s2 += b
		s3 += c
		s4 += d
	}

	state[0] = s1
	state[1] = s2
	state[2] = s3
	state[3] = s4
}

// MD4State represents the internal state of the MD4 hash algorithm.
type MD4State struct {
	state  [4]uint32
	count  [2]uint32
	buffer [64]byte
}

// NewMD4State creates and initializes a new MD4 state.
func NewMD4State() *MD4State {
	s := MD4State{}
	s.Reset()

	return &s
}

// New returns a new hash.Hash computing the MD4 checksum.
func New() hash.Hash {
	return NewMD4State()
}

// Reset reinitializes the MD4 state to its initial configuration.
func (s *MD4State) Reset() {
	s.count[0] = 0
	s.count[1] = 0
	s.state = consts.InitialState
	clear(s.buffer[:])
}

// Update processes the next chunk of input data.
func (s *MD4State) Update(input []byte) {
	index := int((s.count[0] >> 3) & 0x3f) // mod 64

	s.count[0] += uint32(len(input)) << 3
	if s.count[0] < uint32(len(input))<<3 {
		s.count[1]++
	}
	s.count[1] += uint32(len(input)) >> 29

	start := 0
	if index > 0 {
		start = copy(s.buffer[index:], input)
		if index+start < MD4BlockSize {
			return
		}

		MD4Transform(&s.state, s.buffer[:])
	}

	if start < len(input) {
		MD4Transform(&s.state, input[start:])
	}

	remaining := (len(input) - start) % MD4BlockSize
	if remaining != 0 {
		copy(s.buffer[:], input[len(input)-remaining:])
	}
}

func (s *MD4State) Final() [16]byte {
	var bits [8]byte
	var index, padLen int

	Encode(bits[:], s.count[:])
	index = int((s.count[0] >> 3) & 0x3f)
	padLen = (120 - index)
	if index < 56 {
		padLen = 56 - index
	}

	s.Update(consts.Padding[:padLen])
	s.Update(bits[:])
	var digest [16]byte
	Encode(digest[:], s.state[:])
	s.Reset()

	return digest
}

// Write appends more data to the hash.
func (s *MD4State) Write(p []byte) (n int, err error) {
	s.Update(p)
	return len(p), nil
}

// Sum appends the current hash to b and returns the resulting slice.
// It does not change the underlying hash state.
func (s *MD4State) Sum(b []byte) []byte {
	clone := *s
	digest := clone.Final()
	return append(b, digest[:]...)
}

// Size returns the number of bytes in the digest.
func (s *MD4State) Size() int {
	return MD4OutputSize
}

// BlockSize returns the hash algorithm's block size.
func (s *MD4State) BlockSize() int {
	return MD4BlockSize
}

// Sum returns the MD4 checksum of data.
func Sum(data []byte) []byte {
	s := NewMD4State()
	s.Update(data)
	digest := s.Final()
	return digest[:]
}
