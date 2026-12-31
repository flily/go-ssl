// Package md5 implements the MD5 hash algorithm as defined in RFC 1321.
//
// MD5 is cryptographically broken and should not be used for secure applications.
package md5

import (
	"github.com/flily/go-ssl/hash/md5/consts"
)

const (
	MD5BlockSize  = consts.BlockSize
	MD5OutputSize = consts.OutputSize

	S11, S12, S13, S14 = consts.S11, consts.S12, consts.S13, consts.S14
	S21, S22, S23, S24 = consts.S21, consts.S22, consts.S23, consts.S24
	S31, S32, S33, S34 = consts.S31, consts.S32, consts.S33, consts.S34
	S41, S42, S43, S44 = consts.S41, consts.S42, consts.S43, consts.S44
)

func RotateLeft(x uint32, n uint32) uint32 {
	return (x << n) | (x >> (32 - n))
}

func FF(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	// F(x, y, z) = (x & y) | (^x & z)
	// a += F(b, c, d) + x + ac
	n := a + ac + x + (d ^ (b & (c ^ d)))
	return RotateLeft(n, s) + b
}

func GG(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	// G(x, y, z) = (x & z) | (y & ^z)
	// a += G(b, c, d) + x + ac
	n := a + ac + x + ((c & ^d) | (b & d))
	return RotateLeft(n, s) + b
}

func HH(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	// H(x, y, z) = x ^ y ^ z
	// a += H(b, c, d) + x + ac
	n := a + ac + x + (b ^ (c ^ d))
	return RotateLeft(n, s) + b
}

func II(a uint32, b uint32, c uint32, d uint32, x uint32, s uint32, ac uint32) uint32 {
	// I(x, y, z) = y ^ (x | ^z)
	// a += I(b, c, d) + x + ac
	n := a + ac + x + (c ^ (b | ^d))
	return RotateLeft(n, s) + b
}

func MD5Transform(state *[4]uint32, block []byte) {
	var x [16]uint32

	aa, bb, cc, dd := state[0], state[1], state[2], state[3]
	length := len(block)
	for start := 0; start+MD5BlockSize <= length; start += MD5BlockSize {
		a, b, c, d := aa, bb, cc, dd
		Decode(x[:], block[start:])

		/* Round 1 */
		a = FF(a, b, c, d, x[0], S11, consts.T[0])
		d = FF(d, a, b, c, x[1], S12, consts.T[1])
		c = FF(c, d, a, b, x[2], S13, consts.T[2])
		b = FF(b, c, d, a, x[3], S14, consts.T[3])
		a = FF(a, b, c, d, x[4], S11, consts.T[4])
		d = FF(d, a, b, c, x[5], S12, consts.T[5])
		c = FF(c, d, a, b, x[6], S13, consts.T[6])
		b = FF(b, c, d, a, x[7], S14, consts.T[7])
		a = FF(a, b, c, d, x[8], S11, consts.T[8])
		d = FF(d, a, b, c, x[9], S12, consts.T[9])
		c = FF(c, d, a, b, x[10], S13, consts.T[10])
		b = FF(b, c, d, a, x[11], S14, consts.T[11])
		a = FF(a, b, c, d, x[12], S11, consts.T[12])
		d = FF(d, a, b, c, x[13], S12, consts.T[13])
		c = FF(c, d, a, b, x[14], S13, consts.T[14])
		b = FF(b, c, d, a, x[15], S14, consts.T[15])

		/* Round 2 */
		a = GG(a, b, c, d, x[1], S21, consts.T[16])
		d = GG(d, a, b, c, x[6], S22, consts.T[17])
		c = GG(c, d, a, b, x[11], S23, consts.T[18])
		b = GG(b, c, d, a, x[0], S24, consts.T[19])
		a = GG(a, b, c, d, x[5], S21, consts.T[20])
		d = GG(d, a, b, c, x[10], S22, consts.T[21])
		c = GG(c, d, a, b, x[15], S23, consts.T[22])
		b = GG(b, c, d, a, x[4], S24, consts.T[23])
		a = GG(a, b, c, d, x[9], S21, consts.T[24])
		d = GG(d, a, b, c, x[14], S22, consts.T[25])
		c = GG(c, d, a, b, x[3], S23, consts.T[26])
		b = GG(b, c, d, a, x[8], S24, consts.T[27])
		a = GG(a, b, c, d, x[13], S21, consts.T[28])
		d = GG(d, a, b, c, x[2], S22, consts.T[29])
		c = GG(c, d, a, b, x[7], S23, consts.T[30])
		b = GG(b, c, d, a, x[12], S24, consts.T[31])

		/* Round 3 */
		a = HH(a, b, c, d, x[5], S31, consts.T[32])
		d = HH(d, a, b, c, x[8], S32, consts.T[33])
		c = HH(c, d, a, b, x[11], S33, consts.T[34])
		b = HH(b, c, d, a, x[14], S34, consts.T[35])
		a = HH(a, b, c, d, x[1], S31, consts.T[36])
		d = HH(d, a, b, c, x[4], S32, consts.T[37])
		c = HH(c, d, a, b, x[7], S33, consts.T[38])
		b = HH(b, c, d, a, x[10], S34, consts.T[39])
		a = HH(a, b, c, d, x[13], S31, consts.T[40])
		d = HH(d, a, b, c, x[0], S32, consts.T[41])
		c = HH(c, d, a, b, x[3], S33, consts.T[42])
		b = HH(b, c, d, a, x[6], S34, consts.T[43])
		a = HH(a, b, c, d, x[9], S31, consts.T[44])
		d = HH(d, a, b, c, x[12], S32, consts.T[45])
		c = HH(c, d, a, b, x[15], S33, consts.T[46])
		b = HH(b, c, d, a, x[2], S34, consts.T[47])

		/* Round 4 */
		a = II(a, b, c, d, x[0], S41, consts.T[48])
		d = II(d, a, b, c, x[7], S42, consts.T[49])
		c = II(c, d, a, b, x[14], S43, consts.T[50])
		b = II(b, c, d, a, x[5], S44, consts.T[51])
		a = II(a, b, c, d, x[12], S41, consts.T[52])
		d = II(d, a, b, c, x[3], S42, consts.T[53])
		c = II(c, d, a, b, x[10], S43, consts.T[54])
		b = II(b, c, d, a, x[1], S44, consts.T[55])
		a = II(a, b, c, d, x[8], S41, consts.T[56])
		d = II(d, a, b, c, x[15], S42, consts.T[57])
		c = II(c, d, a, b, x[6], S43, consts.T[58])
		b = II(b, c, d, a, x[13], S44, consts.T[59])
		a = II(a, b, c, d, x[4], S41, consts.T[60])
		d = II(d, a, b, c, x[11], S42, consts.T[61])
		c = II(c, d, a, b, x[2], S43, consts.T[62])
		b = II(b, c, d, a, x[9], S44, consts.T[63])

		aa += a
		bb += b
		cc += c
		dd += d
	}

	state[0], state[1], state[2], state[3] = aa, bb, cc, dd
}

func Encode(output []byte, input []uint32) {
	for j := 0; j < len(output); j += 4 {
		i := j / 4
		output[j+0] = byte((input[i] >> 0) & 0xff)
		output[j+1] = byte((input[i] >> 8) & 0xff)
		output[j+2] = byte((input[i] >> 16) & 0xff)
		output[j+3] = byte((input[i] >> 24) & 0xff)
	}
}

func Decode(output []uint32, input []byte) {
	for i := range output {
		output[i] = uint32(input[i*4]) | (uint32(input[i*4+1]) << 8) |
			(uint32(input[i*4+2]) << 16) | (uint32(input[i*4+3]) << 24)
	}
}

type MD5Context struct {
	state  [4]uint32
	count  [2]uint32
	buffer [64]byte
}

func NewMD5Context() *MD5Context {
	c := &MD5Context{}
	c.Reset()
	return c
}

func (c *MD5Context) Reset() {
	c.count[0] = 0
	c.count[1] = 0

	c.state = consts.InitialState
}

func (c *MD5Context) Update(input []byte) {
	index := int((c.count[0] >> 3) & 0x3f)

	c.count[0] += uint32(len(input)) << 3
	if c.count[0] < uint32(len(input)<<3) {
		c.count[1]++
	}
	c.count[1] += uint32(len(input)) >> 29

	start := 0
	if index > 0 {
		start = copy(c.buffer[index:], input)
		if index+start < MD5BlockSize {
			return
		}

		MD5Transform(&c.state, c.buffer[:])
	}

	if start < len(input) {
		MD5Transform(&c.state, input[start:])
	}

	remaining := (len(input) - start) % MD5BlockSize
	if remaining != 0 {
		copy(c.buffer[:], input[len(input)-remaining:])
	}
}

func (c *MD5Context) Final() [16]byte {
	var bits [8]byte

	Encode(bits[:], c.count[:])

	index := (c.count[0] >> 3) & 0x3f
	padLen := 120 - int(index)
	if index < 56 {
		padLen = 56 - int(index)
	}
	c.Update(consts.Padding[:padLen])

	c.Update(bits[:])

	var digest [16]byte
	Encode(digest[:], c.state[:])

	c.Reset()
	return digest
}

func (c *MD5Context) Size() int {
	return MD5OutputSize
}

func (c *MD5Context) BlockSize() int {
	return MD5BlockSize
}

func (c *MD5Context) Write(p []byte) (n int, err error) {
	c.Update(p)
	return len(p), nil
}

func (c *MD5Context) Sum(in []byte) []byte {
	cc := *c
	digest := cc.Final()
	return append(in, digest[:]...)
}

func Sum(data []byte) [16]byte {
	c := NewMD5Context()
	c.Update(data)
	return c.Final()
}
