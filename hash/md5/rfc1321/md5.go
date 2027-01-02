// Copyright (C) 1991-2, RSA Data Security, Inc. Created 1991. All
// rights reserved.
//
// License to copy and use this software is granted provided that it
// is identified as the "RSA Data Security, Inc. MD5 Message-Digest
// Algorithm" in all material mentioning or referencing this software
// or this function.
//
// License is also granted to make and use derivative works provided
// that such works are identified as "derived from the RSA Data
// Security, Inc. MD5 Message-Digest Algorithm" in all material
// mentioning or referencing the derived work.
//
// RSA Data Security, Inc. makes no representations concerning either
// the merchantability of this software or the suitability of this
// software for any particular purpose. It is provided "as is"
// without express or implied warranty of any kind.
//
// These notices must be retained in any copies of any part of this
// documentation and/or software.

// Package md5 implements the MD5 hash algorithm as defined in RFC 1321.
//
// MD5 is cryptographically broken and should not be used for secure applications.
package md5

import (
	"hash"

	"github.com/flily/go-ssl/hash/md5/consts"
)

const (
	BlockSize  = consts.BlockSize
	OutputSize = consts.OutputSize

	S11, S12, S13, S14 = consts.S11, consts.S12, consts.S13, consts.S14
	S21, S22, S23, S24 = consts.S21, consts.S22, consts.S23, consts.S24
	S31, S32, S33, S34 = consts.S31, consts.S32, consts.S33, consts.S34
	S41, S42, S43, S44 = consts.S41, consts.S42, consts.S43, consts.S44
)

/* F, G, H and I are basic MD5 functions.
 */

// #define F(x, y, z) (((x) & (y)) | ((~x) & (z)))
func F(x uint32, y uint32, z uint32) uint32 {
	return (x & y) | (^x & z)
}

// #define G(x, y, z) (((x) & (z)) | ((y) & (~z)))
func G(x uint32, y uint32, z uint32) uint32 {
	return (x & z) | (y & ^z)
}

// #define H(x, y, z) ((x) ^ (y) ^ (z))
func H(x uint32, y uint32, z uint32) uint32 {
	return x ^ y ^ z
}

// #define I(x, y, z) ((y) ^ ((x) | (~z)))
func I(x uint32, y uint32, z uint32) uint32 {
	return y ^ (x | ^z)
}

/* ROTATE_LEFT rotates x left n bits.
 */
// #define ROTATE_LEFT(x, n) (((x) << (n)) | ((x) >> (32-(n))))
func RotateLeft(x uint32, n uint32) uint32 {
	return (x << n) | (x >> (32 - n))
}

/* FF, GG, HH, and II transformations for rounds 1, 2, 3, and 4.
Rotation is separate from addition to prevent recomputation.
*/

//	#define FF(a, b, c, d, x, s, ac) { \
//	 (a) += F ((b), (c), (d)) + (x) + (UINT4)(ac); \
//	 (a) = ROTATE_LEFT ((a), (s)); \
//	 (a) += (b); \
//	 }
func FF(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	a += F(b, c, d) + x + ac
	a = RotateLeft(a, s)
	return a + b
}

//	#define GG(a, b, c, d, x, s, ac) { \
//	 (a) += G ((b), (c), (d)) + (x) + (UINT4)(ac); \
//	 (a) = ROTATE_LEFT ((a), (s)); \
//	 (a) += (b); \
//	  }
func GG(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	a += G(b, c, d) + x + ac
	a = RotateLeft(a, s)
	return a + b
}

//	#define HH(a, b, c, d, x, s, ac) { \
//	 (a) += H ((b), (c), (d)) + (x) + (UINT4)(ac); \
//	 (a) = ROTATE_LEFT ((a), (s)); \
//	 (a) += (b); \
//	  }
func HH(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	a += H(b, c, d) + x + ac
	a = RotateLeft(a, s)
	return a + b
}

//	#define II(a, b, c, d, x, s, ac) { \
//	 (a) += I ((b), (c), (d)) + (x) + (UINT4)(ac); \
//	 (a) = ROTATE_LEFT ((a), (s)); \
//	 (a) += (b); \
//	  }
func II(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	a += I(b, c, d) + x + ac
	a = RotateLeft(a, s)
	return a + b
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

	// for (i = 0, j = 0; j < len; i++, j += 4) {
	for i, j := 0, 0; j < len(output); i, j = i+1, j+4 {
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

	// for (i = 0, j = 0; j < len; i++, j += 4)
	for i, j := 0, 0; j < len(input); i, j = i+1, j+4 {
		// output[i] = ((UINT4)input[j]) | (((UINT4)input[j+1]) << 8) |
		//   (((UINT4)input[j+2]) << 16) | (((UINT4)input[j+3]) << 24);
		output[i] = uint32(input[j]) | (uint32(input[j+1]) << 8) |
			(uint32(input[j+2]) << 16) | (uint32(input[j+3]) << 24)
	}
}

/* MD5 basic transformation. Transforms state based on block.
 */
// static void MD5Transform (state, block)
// UINT4 state[4];
// unsigned char block[64];
func MD5Transform(state []uint32, block []byte) {
	// UINT4 a = state[0], b = state[1], c = state[2], d = state[3], x[16];
	a, b, c, d := state[0], state[1], state[2], state[3]
	var x [16]uint32

	// Decode (x, block, 64);
	Decode(x[:], block[:])

	/* Round 1 */
	a = FF(a, b, c, d, x[0], S11, 0xd76aa478)
	d = FF(d, a, b, c, x[1], S12, 0xe8c7b756)
	c = FF(c, d, a, b, x[2], S13, 0x242070db)
	b = FF(b, c, d, a, x[3], S14, 0xc1bdceee)
	a = FF(a, b, c, d, x[4], S11, 0xf57c0faf)
	d = FF(d, a, b, c, x[5], S12, 0x4787c62a)
	c = FF(c, d, a, b, x[6], S13, 0xa8304613)
	b = FF(b, c, d, a, x[7], S14, 0xfd469501)
	a = FF(a, b, c, d, x[8], S11, 0x698098d8)
	d = FF(d, a, b, c, x[9], S12, 0x8b44f7af)
	c = FF(c, d, a, b, x[10], S13, 0xffff5bb1)
	b = FF(b, c, d, a, x[11], S14, 0x895cd7be)
	a = FF(a, b, c, d, x[12], S11, 0x6b901122)
	d = FF(d, a, b, c, x[13], S12, 0xfd987193)
	c = FF(c, d, a, b, x[14], S13, 0xa679438e)
	b = FF(b, c, d, a, x[15], S14, 0x49b40821)

	/* Round 2 */
	a = GG(a, b, c, d, x[1], S21, 0xf61e2562)
	d = GG(d, a, b, c, x[6], S22, 0xc040b340)
	c = GG(c, d, a, b, x[11], S23, 0x265e5a51)
	b = GG(b, c, d, a, x[0], S24, 0xe9b6c7aa)
	a = GG(a, b, c, d, x[5], S21, 0xd62f105d)
	d = GG(d, a, b, c, x[10], S22, 0x2441453)
	c = GG(c, d, a, b, x[15], S23, 0xd8a1e681)
	b = GG(b, c, d, a, x[4], S24, 0xe7d3fbc8)
	a = GG(a, b, c, d, x[9], S21, 0x21e1cde6)
	d = GG(d, a, b, c, x[14], S22, 0xc33707d6)
	c = GG(c, d, a, b, x[3], S23, 0xf4d50d87)
	b = GG(b, c, d, a, x[8], S24, 0x455a14ed)
	a = GG(a, b, c, d, x[13], S21, 0xa9e3e905)
	d = GG(d, a, b, c, x[2], S22, 0xfcefa3f8)
	c = GG(c, d, a, b, x[7], S23, 0x676f02d9)
	b = GG(b, c, d, a, x[12], S24, 0x8d2a4c8a)

	/* Round 3 */
	a = HH(a, b, c, d, x[5], S31, 0xfffa3942)
	d = HH(d, a, b, c, x[8], S32, 0x8771f681)
	c = HH(c, d, a, b, x[11], S33, 0x6d9d6122)
	b = HH(b, c, d, a, x[14], S34, 0xfde5380c)
	a = HH(a, b, c, d, x[1], S31, 0xa4beea44)
	d = HH(d, a, b, c, x[4], S32, 0x4bdecfa9)
	c = HH(c, d, a, b, x[7], S33, 0xf6bb4b60)
	b = HH(b, c, d, a, x[10], S34, 0xbebfbc70)
	a = HH(a, b, c, d, x[13], S31, 0x289b7ec6)
	d = HH(d, a, b, c, x[0], S32, 0xeaa127fa)
	c = HH(c, d, a, b, x[3], S33, 0xd4ef3085)
	b = HH(b, c, d, a, x[6], S34, 0x4881d05)
	a = HH(a, b, c, d, x[9], S31, 0xd9d4d039)
	d = HH(d, a, b, c, x[12], S32, 0xe6db99e5)
	c = HH(c, d, a, b, x[15], S33, 0x1fa27cf8)
	b = HH(b, c, d, a, x[2], S34, 0xc4ac5665)

	/* Round 4 */
	a = II(a, b, c, d, x[0], S41, 0xf4292244)
	d = II(d, a, b, c, x[7], S42, 0x432aff97)
	c = II(c, d, a, b, x[14], S43, 0xab9423a7)
	b = II(b, c, d, a, x[5], S44, 0xfc93a039)
	a = II(a, b, c, d, x[12], S41, 0x655b59c3)
	d = II(d, a, b, c, x[3], S42, 0x8f0ccc92)
	c = II(c, d, a, b, x[10], S43, 0xffeff47d)
	b = II(b, c, d, a, x[1], S44, 0x85845dd1)
	a = II(a, b, c, d, x[8], S41, 0x6fa87e4f)
	d = II(d, a, b, c, x[15], S42, 0xfe2ce6e0)
	c = II(c, d, a, b, x[6], S43, 0xa3014314)
	b = II(b, c, d, a, x[13], S44, 0x4e0811a1)
	a = II(a, b, c, d, x[4], S41, 0xf7537e82)
	d = II(d, a, b, c, x[11], S42, 0xbd3af235)
	c = II(c, d, a, b, x[2], S43, 0x2ad7d2bb)
	b = II(b, c, d, a, x[9], S44, 0xeb86d391)

	state[0] += a
	state[1] += b
	state[2] += c
	state[3] += d

	/* Zeroize sensitive information.
	 */
	// MD5_memset ((POINTER)x, 0, sizeof (x));
	clear(x[:])
}

// Context represents the internal state of the MD5 hash algorithm.
type Context struct {
	state  [4]uint32
	count  [2]uint32
	buffer [64]byte
}

// NewContext returns a new MD5 context with initialized state.
func NewContext() *Context {
	c := &Context{}
	c.Reset()

	return c
}

/* MD5 initialization. Begins an MD5 operation, writing a new context.
 */
// void MD5Init (context)
// MD5_CTX *context;                                        /* context */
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

/* MD5 block update operation. Continues an MD5 message-digest
operation, processing another message block, and updating the
context.
*/
// void MD5Update (context, input, inputLen)
// MD5_CTX *context;                                        /* context */
// unsigned char *input;                                /* input block */
// unsigned int inputLen;                     /* length of input block */
func (c *Context) Update(input []byte) {
	// unsigned int i, index, partLen;

	/* Compute number of bytes mod 64 */
	// index = (unsigned int)((context->count[0] >> 3) & 0x3F);
	index := (c.count[0] >> 3) & 0x3F

	c.count[0] += uint32(len(input)) << 3
	/* Update number of bits */
	// if ((context->count[0] += ((UINT4)inputLen << 3))
	//   < ((UINT4)inputLen << 3))
	if c.count[0] < uint32(len(input)<<3) {
		// context->count[1]++;
		c.count[1]++
	}

	// context->count[1] += ((UINT4)inputLen >> 29);
	c.count[1] += uint32(len(input)) >> 29

	// partLen = 64 - index;
	partLen := 64 - index

	i := 0
	/* Transform as many times as possible.
	 */
	// if (inputLen >= partLen) {
	if uint32(len(input)) >= partLen {
		// MD5_memcpy
		//   ((POINTER)&context->buffer[index], (POINTER)input, partLen);
		copy(c.buffer[index:], input[:partLen])
		// MD5Transform (context->state, context->buffer);
		MD5Transform(c.state[:], c.buffer[:])

		//  for (i = partLen; i + 63 < inputLen; i += 64)
		for i = int(partLen); i+63 < len(input); i += 64 {
			//    MD5Transform (context->state, &input[i]);
			MD5Transform(c.state[:], input[i:i+64])
		}

		//  index = 0;
		index = 0

	} else {
		//  i = 0;
		i = 0
	}

	/* Buffer remaining input */
	// MD5_memcpy
	//   ((POINTER)&context->buffer[index], (POINTER)&input[i],
	//   inputLen-i);
	copy(c.buffer[index:], input[i:])
}

/* MD5 finalization. Ends an MD5 message-digest operation, writing the
the message digest and zeroizing the context.
*/
// void MD5Final (digest, context)
// unsigned char digest[16];                         /* message digest */
// MD5_CTX *context;                                       /* context */
func (c *Context) Final() [OutputSize]byte {
	// unsigned char bits[8];
	var bits [8]byte
	// unsigned int index, padLen;

	/* Save number of bits */
	// Encode (bits, context->count, 8);
	Encode(bits[:], c.count[:])

	/* Pad out to 56 mod 64.
	 */
	// index = (unsigned int)((context->count[0] >> 3) & 0x3f);
	index := (c.count[0] >> 3) & 0x3f
	// padLen = (index < 56) ? (56 - index) : (120 - index);
	padLen := 120 - int(index)
	if index < 56 {
		padLen = 56 - int(index)
	}
	// MD5Update (context, PADDING, padLen);
	c.Update(consts.Padding[:padLen])

	/* Append length (before padding) */
	// MD5Update (context, bits, 8);
	c.Update(bits[:])

	/* Store state in digest */
	// Encode (digest, context->state, 16);
	var digest [OutputSize]byte
	Encode(digest[:], c.state[:])

	/* Zeroize sensitive information.
	 */
	// MD5_memset ((POINTER)context, 0, sizeof (*context));
	c.Reset()

	return digest
}

// implement hash.Hash interface for MD5 Context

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

// New returns a new hash.Hash computing the MD5 checksum.
func New() hash.Hash {
	return NewContext()
}

// Sum returns the MD5 checksum of data.
func Sum(data []byte) [OutputSize]byte {
	c := NewContext()
	c.Update(data)

	return c.Final()
}
