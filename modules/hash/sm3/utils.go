package sm3

import (
	"math/bits"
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

func makeSS1(a uint32, e uint32, j uint32) uint32 {
	p1 := rlshift(a, 12)
	p2 := e
	tj := TjSmall
	if j >= 16 {
		tj = TjBig
	}

	p3 := rlshift(tj, int(j))

	return bits.RotateLeft32(p1+p2+p3, 7)
}

func makeSS2(ss1 uint32, a uint32) uint32 {
	return ss1 ^ rlshift(a, 12)
}

func makeTT1(j, a, b, c, d, ss2, wpj uint32) uint32 {
	ff := uint32(0)
	if j < 16 {
		ff = FF1(a, b, c)
	} else {
		ff = FF2(a, b, c)
	}

	return ff + d + ss2 + wpj
}

func makeTT2(j, e, f, g, h, ss1, wj uint32) uint32 {
	gg := uint32(0)
	if j < 16 {
		gg = GG1(e, f, g)
	} else {
		gg = GG2(e, f, g)
	}

	return gg + h + ss1 + wj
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
	var words [8]uint32

	Expand(b, &w, &wp)
	copy(words[:], v[:])

	for j := range uint32(64) {
		ss1 := makeSS1(words[rA], words[rE], j)
		ss2 := makeSS2(ss1, words[rA])
		tt1 := makeTT1(j, words[rA], words[rB], words[rC], words[rD], ss2, wp[j])
		tt2 := makeTT2(j, words[rE], words[rF], words[rG], words[rH], ss1, w[j])

		words[rA], words[rB], words[rC], words[rD] = tt1, words[rA], rlshift(words[rB], 9), words[rC]
		words[rE], words[rF], words[rG], words[rH] = P0(tt2), words[rE], rlshift(words[rF], 19), words[rG]
	}

	for i, word := range words {
		v[i] ^= word
	}
}
