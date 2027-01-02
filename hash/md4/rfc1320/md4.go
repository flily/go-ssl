// Copyright (C) 1990-2, RSA Data Security, Inc. All rights reserved.
//
// License to copy and use this software is granted provided that it
// is identified as the "RSA Data Security, Inc. MD4 Message-Digest
// Algorithm" in all material mentioning or referencing this software
// or this function.
//
// License is also granted to make and use derivative works provided
// that such works are identified as "derived from the RSA Data
// Security, Inc. MD4 Message-Digest Algorithm" in all material
// mentioning or referencing the derived work.
//
// RSA Data Security, Inc. makes no representations concerning either
// the merchantability of this software or the suitability of this
// software for any particular purpose. It is provided "as is"
// without express or implied warranty of any kind.
// These notices must be retained in any copies of any part of this
// documentation and/or software.

// Package md4 implements the MD4 hash algorithm as defined in RFC 1320.
//
// Deprecated: MD4 is cryptographically broken and should only be used where
// compatibility with legacy systems, not security, is the goal.
package md4

import (
	"hash"

	"github.com/flily/go-ssl/hash/md4/consts"
)

const (
	OutputSize = consts.MD4OutputSize
	BlockSize  = consts.MD4BlockSize

	S11, S12, S13, S14 = consts.S11, consts.S12, consts.S13, consts.S14
	S21, S22, S23, S24 = consts.S21, consts.S22, consts.S23, consts.S24
	S31, S32, S33, S34 = consts.S31, consts.S32, consts.S33, consts.S34
)

/* F, G and H are basic MD4 functions.
 */

// #define F(x, y, z) (((x) & (y)) | ((~x) & (z)))
func F(x, y, z uint32) uint32 {
	return (x & y) | (^x & z)
}

// #define G(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
func G(x, y, z uint32) uint32 {
	return (x & y) | (x & z) | (y & z)
}

// #define H(x, y, z) ((x) ^ (y) ^ (z))
func H(x, y, z uint32) uint32 {
	return x ^ y ^ z
}

/* ROTATE_LEFT rotates x left n bits.
 */
// #define ROTATE_LEFT(x, n) (((x) << (n)) | ((x) >> (32-(n))))
func RotateLeft(x uint32, n uint32) uint32 {
	return (x << n) | (x >> (32 - n))
}

/* FF, GG and HH are transformations for rounds 1, 2 and 3 */
/* Rotation is separate from addition to prevent recomputation */

//	#define FF(a, b, c, d, x, s) { \
//	    (a) += F ((b), (c), (d)) + (x); \
//	    (a) = ROTATE_LEFT ((a), (s)); \
//	  }
func FF(a, b, c, d, x, s uint32) uint32 {
	a += F(b, c, d) + x
	a = RotateLeft(a, s)
	return a
}

//	#define GG(a, b, c, d, x, s) { \
//	    (a) += G ((b), (c), (d)) + (x) + (UINT4)0x5a827999; \
//	    (a) = ROTATE_LEFT ((a), (s)); \
//	  }
func GG(a, b, c, d, x, s uint32) uint32 {
	a += G(b, c, d) + x + 0x5a827999
	a = RotateLeft(a, s)
	return a
}

//	#define HH(a, b, c, d, x, s) { \
//	    (a) += H ((b), (c), (d)) + (x) + (UINT4)0x6ed9eba1; \
//	    (a) = ROTATE_LEFT ((a), (s)); \
//	  }
func HH(a, b, c, d, x, s uint32) uint32 {
	a += H(b, c, d) + x + 0x6ed9eba1
	a = RotateLeft(a, s)
	return a
}

/* Encodes input (UINT4) into output (unsigned char). Assumes len is
a multiple of 4.
*/
// static void Encode (output, input, len)
// unsigned char *output;
// UINT4 *input;
// unsigned int len;
func Encode(output []byte, input []uint32) {
	// unsigned int i, j;
	var i, j int

	// for (i = 0, j = 0; j < len; i++, j += 4) {
	for i, j = 0, 0; j < len(input)*4; i, j = i+1, j+4 {
		// output[j] = (unsigned char)(input[i] & 0xff);
		output[j] = byte(input[i] & 0xff)
		// output[j+1] = (unsigned char)((input[i] >> 8) & 0xff);
		output[j+1] = byte((input[i] >> 8) & 0xff)
		// output[j+2] = (unsigned char)((input[i] >> 16) & 0xff);
		output[j+2] = byte((input[i] >> 16) & 0xff)
		// output[j+3] = (unsigned char)((input[i] >> 24) & 0xff);
		output[j+3] = byte((input[i] >> 24) & 0xff)
	}
}

/* Decodes input (unsigned char) into output (UINT4). Assumes len is
a multiple of 4.
*/
// static void Decode (output, input, len)
// UINT4 *output;
// unsigned char *input;
// unsigned int len;
func Decode(output []uint32, input []byte) {
	// unsigned int i, j;
	var i, j int

	// for (i = 0, j = 0; j < len; i++, j += 4)
	for i, j = 0, 0; j < len(input); i, j = i+1, j+4 {
		// output[i] = ((UINT4)input[j]) | (((UINT4)input[j+1]) << 8) |
		// (((UINT4)input[j+2]) << 16) | (((UINT4)input[j+3]) << 24);
		output[i] = uint32(input[j]) | (uint32(input[j+1]) << 8) |
			(uint32(input[j+2]) << 16) | (uint32(input[j+3]) << 24)
	}
}

/* MD4 basic transformation. Transforms state based on block.
 */
// static void MD4Transform (state, block)
// UINT4 state[4];
// unsigned char block[64];
func MD4Transform(state []uint32, block []byte) {
	// UINT4 a = state[0], b = state[1], c = state[2], d = state[3], x[16];
	a, b, c, d := state[0], state[1], state[2], state[3]
	var x [16]uint32

	// Decode (x, block, 64);
	Decode(x[:], block)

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

	state[0] += a
	state[1] += b
	state[2] += c
	state[3] += d

	/* Zeroize sensitive information.
	 */
	//   MD4_memset ((POINTER)x, 0, sizeof (x));
	clear(x[:])
}

// Context represents the internal state of the MD4 hash algorithm.
type Context struct {
	state  [4]uint32
	count  [2]uint32
	buffer [64]byte
}

// NewContext returns a new MD4 context with initialized state.
func NewContext() *Context {
	s := &Context{}
	s.Reset()

	return s
}

/* MD4 initialization. Begins an MD4 operation, writing a new context.
 */
// void MD4Init (context)
// MD4_CTX *context;                                        /* context */
func (c *Context) Reset() {
	// context->count[0] = context->count[1] = 0;
	c.count[0] = 0
	c.count[1] = 0

	/* Load magic initialization constants.
	 */
	// context->state[0] = 0x67452301;
	c.state[0] = 0x67452301
	// context->state[1] = 0xefcdab89;
	c.state[1] = 0xefcdab89
	// context->state[2] = 0x98badcfe;
	c.state[2] = 0x98badcfe
	// context->state[3] = 0x10325476;
	c.state[3] = 0x10325476

	clear(c.buffer[:])
}

/* MD4 block update operation. Continues an MD4 message-digest
operation, processing another message block, and updating the
context.
*/
// void MD4Update (context, input, inputLen)
// MD4_CTX *context; /* context */
// unsigned char *input; /* input block */
// unsigned int inputLen; /* length of input block */
func (c *Context) Update(input []byte) {
	// unsigned int i, index, partLen;
	i := 0

	/* Compute number of bytes mod 64 */
	// index = (unsigned int)((context->count[0] >> 3) & 0x3F);
	index := int((c.count[0] >> 3) & 0x3f)

	/* Update number of bits */
	c.count[0] += uint32(len(input)) << 3
	// if ((context->count[0] += ((UINT4)inputLen << 3))
	// < ((UINT4)inputLen << 3))
	if c.count[0] < uint32(len(input))<<3 {
		// context->count[1]++;
		c.count[1]++
	}
	// context->count[1] += ((UINT4)inputLen >> 29);
	c.count[1] += uint32(len(input)) >> 29

	// partLen = 64 - index;
	partLen := 64 - index
	/* Transform as many times as possible.
	 */
	// if (inputLen >= partLen) {
	if len(input) >= partLen {
		// MD4_memcpy
		// ((POINTER)&context->buffer[index], (POINTER)input, partLen);
		copy(c.buffer[index:], input[:partLen])
		// MD4Transform (context->state, context->buffer);
		MD4Transform(c.state[:], c.buffer[:])

		// for (i = partLen; i + 63 < inputLen; i += 64)
		for i = partLen; i+63 < len(input); i += 64 {
			// MD4Transform (context->state, &input[i]);
			MD4Transform(c.state[:], input[i:i+64])
		}
		// index = 0;
		index = 0
		// }
	} else {
		// i = 0;
		i = 0
	}
	/* Buffer remaining input */
	// MD4_memcpy
	// ((POINTER)&context->buffer[index], (POINTER)&input[i],
	// inputLen-i);
	copy(c.buffer[index:], input[i:])
}

/* MD4 finalization. Ends an MD4 message-digest operation, writing the
the message digest and zeroizing the context.
*/
// void MD4Final (digest, context)
// unsigned char digest[16]; /* message digest */
// MD4_CTX *context; /* context */
func (c *Context) Final() [OutputSize]byte {
	// unsigned char bits[8];
	var bits [8]byte
	// unsigned int index, padLen;
	var index, padLen int

	/* Save number of bits */
	// Encode (bits, context->count, 8);
	Encode(bits[:], c.count[:])
	/* Pad out to 56 mod 64.
	 */
	// index = (unsigned int)((context->count[0] >> 3) & 0x3f);
	index = int((c.count[0] >> 3) & 0x3f)
	// padLen = (index < 56) ? (56 - index) : (120 - index);
	padLen = (120 - index)
	if index < 56 {
		padLen = 56 - index
	}

	// MD4Update (context, PADDING, padLen);
	c.Update(consts.Padding[:padLen])
	/* Append length (before padding) */
	// MD4Update (context, bits, 8);
	c.Update(bits[:])
	/* Store state in digest */
	// Encode (digest, context->state, 16);
	var digest [OutputSize]byte
	Encode(digest[:], c.state[:])
	// /* Zeroize sensitive information.
	// */
	// MD4_memset ((POINTER)context, 0, sizeof (*context));
	c.Reset()

	return digest
}

// implement hash.Hash interface for MD4 Context

// Write data and updates the hash state.
// It implements the io.Writer interface and never returns an error.
func (c *Context) Write(p []byte) (n int, err error) {
	c.Update(p)
	return len(p), nil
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

// New returns a new hash.Hash computing the MD4 checksum.
func New() hash.Hash {
	return NewContext()
}

// Sum returns the MD4 checksum of data.
func Sum(data []byte) [OutputSize]byte {
	s := NewContext()
	s.Update(data)

	return s.Final()
}
