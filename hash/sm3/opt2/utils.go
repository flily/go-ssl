package sm3

import (
	"encoding/binary"
	"math/bits"

	"github.com/flily/go-ssl/hash/sm3/consts"
)

const (
	rA = 0
	rB = 1
	rC = 2
	rD = 3
	rE = 4
	rF = 5
	rG = 6
	rH = 7
)

var tj = consts.Tj

func rlshift(x uint32, n int) uint32 {
	return bits.RotateLeft32(x, n)
}

func P0(x uint32) uint32 {
	x1 := rlshift(x, 9)
	x2 := rlshift(x, 17)

	return x ^ x1 ^ x2
}

func P1(x uint32) uint32 {
	x1 := rlshift(x, 15)
	x2 := rlshift(x, 23)

	return x ^ x1 ^ x2
}

func FF1(x uint32, y uint32, z uint32) uint32 {
	return x ^ y ^ z
}

func FF2(x uint32, y uint32, z uint32) uint32 {
	// return (x & y) | (x & z) | (y & z)
	return (y & z) ^ ((y ^ z) & x)
}

func GG1(x uint32, y uint32, z uint32) uint32 {
	return x ^ y ^ z
}

func GG2(x uint32, y uint32, z uint32) uint32 {
	// return (x & y) | (^x & z)
	return z ^ (x & (y ^ z))
}

// Expand use message block to generate W and W' arrays for SM3 compression function
// b MUST be 64 bytes long
func Expand(b []byte, w *[68]uint32, wp *[64]uint32) {
	for i := range 16 {
		w[i] = (uint32(b[4*i]) << 24) |
			(uint32(b[4*i+1]) << 16) |
			(uint32(b[4*i+2]) << 8) |
			(uint32(b[4*i+3]) << 0)
	}

	for j := 16; j < 68; j++ {
		part1 := P1(w[j-16] ^ w[j-9] ^ rlshift(w[j-3], 15))
		part2 := rlshift(w[j-13], 7)

		w[j] = part1 ^ part2 ^ w[j-6]
	}

	for j := range 64 {
		wp[j] = w[j] ^ w[j+4]
	}
}

// CF is the compression function of SM3.
func CF(block []byte, v []uint32) {
	for start := 0; start+SM3BlockSize <= len(block); start += SM3BlockSize {
		a, b, c, d := v[rA], v[rB], v[rC], v[rD]
		e, f, g, h := v[rE], v[rF], v[rG], v[rH]

		var w [68]uint32
		w[0] = binary.BigEndian.Uint32(block[start:])
		w[1] = binary.BigEndian.Uint32(block[start+4:])
		w[2] = binary.BigEndian.Uint32(block[start+8:])
		w[3] = binary.BigEndian.Uint32(block[start+12:])
		w[4] = binary.BigEndian.Uint32(block[start+16:])
		w[5] = binary.BigEndian.Uint32(block[start+20:])
		w[6] = binary.BigEndian.Uint32(block[start+24:])
		w[7] = binary.BigEndian.Uint32(block[start+28:])
		w[8] = binary.BigEndian.Uint32(block[start+32:])
		w[9] = binary.BigEndian.Uint32(block[start+36:])
		w[10] = binary.BigEndian.Uint32(block[start+40:])
		w[11] = binary.BigEndian.Uint32(block[start+44:])
		w[12] = binary.BigEndian.Uint32(block[start+48:])
		w[13] = binary.BigEndian.Uint32(block[start+52:])
		w[14] = binary.BigEndian.Uint32(block[start+56:])
		w[15] = binary.BigEndian.Uint32(block[start+60:])

		// round 1-1
		for j := range 12 {
			wjj := w[j] ^ w[j+4]
			dwpj := d + wjj
			hwj := h + w[j]
			ff := FF1(a, b, c)
			gg := GG1(e, f, g)
			a12 := rlshift(a, 12)
			ss1 := rlshift(a12+tj[j]+e, 7)
			tt1 := ff + dwpj + (ss1 ^ a12)
			tt2 := gg + hwj + ss1

			a, b, c, d = tt1, a, rlshift(b, 9), c
			e, f, g, h = P0(tt2), e, rlshift(f, 19), g
		}

		{
			// round 1/12
			w[16] = P1(w[0]^w[7]^rlshift(w[13], 15)) ^ rlshift(w[3], 7) ^ w[10]
			wjj := w[12] ^ w[16]
			dwpj := d + wjj
			hwj := h + w[12]
			ff := FF1(a, b, c)
			gg := GG1(e, f, g)
			a12 := rlshift(a, 12)
			ss1 := rlshift(a12+tj[12]+e, 7)
			tt1 := ff + dwpj + (ss1 ^ a12)
			tt2 := gg + hwj + ss1

			a, b, c, d = tt1, a, rlshift(b, 9), c
			e, f, g, h = P0(tt2), e, rlshift(f, 19), g
		}

		{
			// round 1/13
			w[17] = P1(w[1]^w[8]^rlshift(w[14], 15)) ^ rlshift(w[4], 7) ^ w[11]
			wjj := w[13] ^ w[17]
			dwpj := d + wjj
			hwj := h + w[13]
			ff := FF1(a, b, c)
			gg := GG1(e, f, g)
			a12 := rlshift(a, 12)
			ss1 := rlshift(a12+tj[13]+e, 7)
			tt1 := ff + dwpj + (ss1 ^ a12)
			tt2 := gg + hwj + ss1

			a, b, c, d = tt1, a, rlshift(b, 9), c
			e, f, g, h = P0(tt2), e, rlshift(f, 19), g
		}

		{
			// round 1/14
			w[18] = P1(w[2]^w[9]^rlshift(w[15], 15)) ^ rlshift(w[5], 7) ^ w[12]
			wjj := w[14] ^ w[18]
			dwpj := d + wjj
			hwj := h + w[14]
			ff := FF1(a, b, c)
			gg := GG1(e, f, g)
			a12 := rlshift(a, 12)
			ss1 := rlshift(a12+tj[14]+e, 7)
			tt1 := ff + dwpj + (ss1 ^ a12)
			tt2 := gg + hwj + ss1

			a, b, c, d = tt1, a, rlshift(b, 9), c
			e, f, g, h = P0(tt2), e, rlshift(f, 19), g
		}

		{
			// round 1/15
			w[19] = P1(w[3]^w[10]^rlshift(w[16], 15)) ^ rlshift(w[6], 7) ^ w[13]
			wjj := w[15] ^ w[19]
			dwpj := d + wjj
			hwj := h + w[15]
			ff := FF1(a, b, c)
			gg := GG1(e, f, g)
			a12 := rlshift(a, 12)
			ss1 := rlshift(a12+tj[15]+e, 7)
			tt1 := ff + dwpj + (ss1 ^ a12)
			tt2 := gg + hwj + ss1

			a, b, c, d = tt1, a, rlshift(b, 9), c
			e, f, g, h = P0(tt2), e, rlshift(f, 19), g
		}

		for j := 16; j < 64; j++ {
			w[j+4] = P1(w[j-12]^w[j-5]^rlshift(w[j+1], 15)) ^ rlshift(w[j-9], 7) ^ w[j-2]
			hwj := h + w[j]
			wjj := w[j] ^ w[j+4]
			ff := FF2(a, b, c)
			gg := GG2(e, f, g)
			dwpj := d + wjj
			a12 := rlshift(a, 12)
			ss1 := rlshift(a12+tj[j]+e, 7)
			tt1 := ff + dwpj + (ss1 ^ a12)
			tt2 := gg + hwj + ss1

			a, b, c, d = tt1, a, rlshift(b, 9), c
			e, f, g, h = P0(tt2), e, rlshift(f, 19), g
		}

		v[rA] ^= a
		v[rB] ^= b
		v[rC] ^= c
		v[rD] ^= d
		v[rE] ^= e
		v[rF] ^= f
		v[rG] ^= g
		v[rH] ^= h
	}
}
