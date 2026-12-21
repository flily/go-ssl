package sm3

import (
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
	return (x & y) | (x & z) | (y & z)
}

func GG1(x uint32, y uint32, z uint32) uint32 {
	return x ^ y ^ z
}

func GG2(x uint32, y uint32, z uint32) uint32 {
	return (x & y) | (^x & z)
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
func CF(b []byte, v []uint32) {
	var w [68]uint32
	var wp [64]uint32
	var aa, bb, cc, dd, ee, ff, gg, hh uint32

	Expand(b, &w, &wp)
	aa, bb, cc, dd = v[rA], v[rB], v[rC], v[rD]
	ee, ff, gg, hh = v[rE], v[rF], v[rG], v[rH]

	for j := range uint32(16) {
		tjj := rlshift(consts.TjSmall, int(j))
		a12 := rlshift(aa, 12)
		ss1 := rlshift(a12+ee+tjj, 7)
		ss2 := ss1 ^ a12
		tt1 := FF1(aa, bb, cc) + dd + ss2 + wp[j]
		tt2 := GG1(ee, ff, gg) + hh + ss1 + w[j]

		aa, bb, cc, dd = tt1, aa, rlshift(bb, 9), cc
		ee, ff, gg, hh = P0(tt2), ee, rlshift(ff, 19), gg
	}

	for j := 16; j < 64; j++ {
		tjj := rlshift(consts.TjBig, int(j))
		a12 := rlshift(aa, 12)
		ss1 := rlshift(a12+ee+tjj, 7)
		ss2 := ss1 ^ a12
		tt1 := FF2(aa, bb, cc) + dd + ss2 + wp[j]
		tt2 := GG2(ee, ff, gg) + hh + ss1 + w[j]

		aa, bb, cc, dd = tt1, aa, rlshift(bb, 9), cc
		ee, ff, gg, hh = P0(tt2), ee, rlshift(ff, 19), gg
	}

	v[rA] ^= aa
	v[rB] ^= bb
	v[rC] ^= cc
	v[rD] ^= dd
	v[rE] ^= ee
	v[rF] ^= ff
	v[rG] ^= gg
	v[rH] ^= hh
}
