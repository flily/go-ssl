// Package ripemd160 implements the RIPEMD-160 hash algorithm as defined
// in RIPEMD-160: A strengthened version of RIPEMD, by Hans Dobbertin,
// Antoon Bosselaers, and Bart Preneel, 18 April 1996.
package ripemd160

import (
	"hash"

	"github.com/flily/go-ssl/hash/ripemd/consts"
)

const (
	BlockSize  = consts.Ripemd160BlockSize
	OutputSize = consts.Ripemd160OutputSize
)

func F(j int, x uint32, y uint32, z uint32) uint32 {
	r := uint32(0)
	switch {
	case 0 <= j && j <= 15:
		r = x ^ y ^ z
	case 16 <= j && j <= 31:
		r = (x & y) | (^x & z)
	case 32 <= j && j <= 47:
		r = (x | ^y) ^ z
	case 48 <= j && j <= 63:
		r = (x & z) | (y & ^z)
	case 64 <= j && j <= 79:
		r = x ^ (y | ^z)
	}

	return r
}

func K(j int) uint32 {
	return consts.Ripemd160K[j/16]
}

func KPrime(j int) uint32 {
	return consts.Ripemd160KPrime[j/16]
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

func Decode(output *[16]uint32, input []byte) {
	for i := range 16 {
		output[i] = uint32(input[i*4+0]) |
			(uint32(input[i*4+1]) << 8) |
			(uint32(input[i*4+2]) << 16) |
			(uint32(input[i*4+3]) << 24)
	}
}

func ROL(n int, x uint32) uint32 {
	return (x << n) | (x >> (32 - n))
}

func Transform(state []uint32, block []byte) {
	h0, h1, h2, h3, h4 := state[0], state[1], state[2], state[3], state[4]

	length := len(block)
	for start := 0; start+BlockSize <= length; start += BlockSize {
		// A := h0; B := h1; C := h2; D= h3; E= h4;
		// A′ := h0; B′ := h1; C′ := h2; D′= h3; E′= h4;
		a, b, c, d, e := h0, h1, h2, h3, h4
		ap, bp, cp, dp, ep := h0, h1, h2, h3, h4

		var xi [16]uint32
		Decode(&xi, block[start:])

		for j := range 80 {
			{
				// T := rol_{s(j)} (A + f(j, B, C, D) + X_i(r(j)) + K(j)) + E;
				x1, kj := xi[consts.Ripemd160R[j]], K(j)
				f := F(j, b, c, d)
				sj := consts.Ripemd160S[j]
				t := ROL(sj, a+f+x1+kj) + e

				// A := E; E := D; D := rol10(C); C := B; B := T
				a, b, c, d, e = e, t, b, ROL(10, c), d
			}
			{
				// T := rol_{s′(j)} (A′ + f(79 - j, B′, C′, D′) + X_{i}(r′(j)) + K′(j)) + E′;
				x1, kj := xi[consts.Ripemd160RPrime[j]], KPrime(j)
				f := F(79-j, bp, cp, dp)
				sj := consts.Ripemd160SPrime[j]
				t := ROL(sj, ap+f+x1+kj) + ep

				// A′ := E′; E′ := D′; D′ := rol10(C′); C′ := B′; B′ := T ;
				ap, bp, cp, dp, ep = ep, t, bp, ROL(10, cp), dp
			}
		}

		// T := h1 + C + D′;
		t := h1 + c + dp

		// h1 := h2 + D + E′; h2 := h3 + E + A′;
		h1 = h2 + d + ep
		h2 = h3 + e + ap

		// h3 := h4 + A + B′; h4 := h0 + B + C′; h0 := T ;
		h3 = h4 + a + bp
		h4 = h0 + b + cp
		h0 = t
	}

	state[0], state[1], state[2], state[3], state[4] = h0, h1, h2, h3, h4
}

// Context represents the state of a RIPEMD-160 hash computation.
type Context struct {
	buffer [64]byte
	count  [2]uint32
	state  [5]uint32
}

func NewContext() *Context {
	ctx := &Context{}
	ctx.Reset()
	return ctx
}

func (c *Context) Reset() {
	clear(c.buffer[:])
	c.count[0] = 0
	c.count[1] = 0

	c.state = consts.Ripemd160InitialState
}

func (c *Context) Update(data []byte) {
	index := int((c.count[0] >> 3) & 0x3f) // mod 64

	c.count[0] += uint32(len(data)) << 3
	if c.count[0] < uint32(len(data))<<3 {
		c.count[1]++
	}
	c.count[1] += uint32(len(data)) >> 29

	start := 0
	if index > 0 {
		start = copy(c.buffer[index:], data)
		if index+start < BlockSize {
			return
		}

		Transform(c.state[:], c.buffer[:])
	}

	if start < len(data) {
		Transform(c.state[:], data[start:])
	}

	remaining := (len(data) - start) % BlockSize
	if remaining != 0 {
		copy(c.buffer[:], data[len(data)-remaining:])
	}
}

func (c *Context) Final() [OutputSize]byte {
	var bits [8]byte

	Encode(bits[:], c.count[:])
	index := int((c.count[0] >> 3) & 0x3f)

	padLen := 120 - index
	if index < 56 {
		padLen = 56 - index
	}

	c.Update(consts.Padding[:padLen])
	c.Update(bits[:])

	var digest [OutputSize]byte
	Encode(digest[:], c.state[:])
	return digest
}

// implement hash.Hash interface for RIPEMD-160 Context

// Write data and updates the hash state.
// It implements the io.Writer interface and never returns an error.
func (c *Context) Write(data []byte) (int, error) {
	c.Update(data)
	return len(data), nil
}

// Sum appends the current hash to b and returns the resulting slice.
// It does not change the underlying hash state.
func (c *Context) Sum(b []byte) []byte {
	clone := *c

	digest := clone.Final()
	return append(b, digest[:]...)
}

// Size returns the number of bytes Sum will return.
func (c *Context) Size() int {
	return OutputSize
}

// BlockSize returns the hash's underlying block size.
// The Write method must be able to accept any amount
// of data, but it may operate more efficiently if all writes
// are a multiple of the block size.
func (c *Context) BlockSize() int {
	return BlockSize
}

// New returns a new hash.Hash computing the RIPEMD-160 checksum.
func New() hash.Hash {
	return NewContext()
}

// Sum returns the RIPEMD-160 checksum of the data.
func Sum(data []byte) [OutputSize]byte {
	ctx := NewContext()
	ctx.Update(data)
	return ctx.Final()
}
