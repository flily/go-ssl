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

// ExpandReduced use message block to generate W arrays for SM3 compression function.
// W' does not need to be stored separately, it can be computed on the fly as w[j] ^ w[j+4]
// b MUST be 64 bytes long
func ExpandReduced(b []byte, w *[68]uint32) {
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
}

func CFRound1(a, b, c, d, e, f, g, h, tjj, wj, wpj uint32) (uint32, uint32, uint32, uint32, uint32, uint32, uint32, uint32) {
	a12 := rlshift(a, 12)
	ss1 := rlshift(a12+e+tjj, 7)
	ss2 := ss1 ^ a12
	tt1 := FF1(a, b, c) + d + ss2 + wpj
	tt2 := GG1(e, f, g) + h + ss1 + wj

	a, b, c, d = tt1, a, rlshift(b, 9), c
	e, f, g, h = P0(tt2), e, rlshift(f, 19), g

	return a, b, c, d, e, f, g, h
}

func CFRound2(a, b, c, d, e, f, g, h, tjj, wj, wpj uint32) (uint32, uint32, uint32, uint32, uint32, uint32, uint32, uint32) {
	a12 := rlshift(a, 12)
	ss1 := rlshift(a12+e+tjj, 7)
	ss2 := ss1 ^ a12
	tt1 := FF2(a, b, c) + d + ss2 + wpj
	tt2 := GG2(e, f, g) + h + ss1 + wj

	a, b, c, d = tt1, a, rlshift(b, 9), c
	e, f, g, h = P0(tt2), e, rlshift(f, 19), g

	return a, b, c, d, e, f, g, h
}

// CF is the compression function of SM3.
func CF(b []byte, v []uint32) {
	var w [68]uint32
	var aa, bb, cc, dd, ee, ff, gg, hh uint32

	ExpandReduced(b, &w)
	aa, bb, cc, dd = v[rA], v[rB], v[rC], v[rD]
	ee, ff, gg, hh = v[rE], v[rF], v[rG], v[rH]

	// for j := range uint32(16) {
	// 	a12 := rlshift(aa, 12)
	// 	ss1 := rlshift(a12+ee+tj[j], 7)
	// 	ss2 := ss1 ^ a12
	// 	tt1 := FF1(aa, bb, cc) + dd + ss2 + (w[j] ^ w[j+4])
	// 	tt2 := GG1(ee, ff, gg) + hh + ss1 + w[j]

	// 	aa, bb, cc, dd = tt1, aa, rlshift(bb, 9), cc
	// 	ee, ff, gg, hh = P0(tt2), ee, rlshift(ff, 19), gg
	// }

	// for j := 16; j < 64; j++ {
	// 	a12 := rlshift(aa, 12)
	// 	ss1 := rlshift(a12+ee+tj[j], 7)
	// 	ss2 := ss1 ^ a12
	// 	tt1 := FF2(aa, bb, cc) + dd + ss2 + (w[j] ^ w[j+4])
	// 	tt2 := GG2(ee, ff, gg) + hh + ss1 + w[j]

	// 	aa, bb, cc, dd = tt1, aa, rlshift(bb, 9), cc
	// 	ee, ff, gg, hh = P0(tt2), ee, rlshift(ff, 19), gg
	// }

	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x79cc4519, w[0], w[0]^w[4])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0xf3988a32, w[1], w[1]^w[5])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0xe7311465, w[2], w[2]^w[6])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0xce6228cb, w[3], w[3]^w[7])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x9cc45197, w[4], w[4]^w[8])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x3988a32f, w[5], w[5]^w[9])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x7311465e, w[6], w[6]^w[10])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0xe6228cbc, w[7], w[7]^w[11])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0xcc451979, w[8], w[8]^w[12])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x988a32f3, w[9], w[9]^w[13])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x311465e7, w[10], w[10]^w[14])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x6228cbce, w[11], w[11]^w[15])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0xc451979c, w[12], w[12]^w[16])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x88a32f39, w[13], w[13]^w[17])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x11465e73, w[14], w[14]^w[18])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound1(aa, bb, cc, dd, ee, ff, gg, hh, 0x228cbce6, w[15], w[15]^w[19])

	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x9d8a7a87, w[16], w[16]^w[20])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x3b14f50f, w[17], w[17]^w[21])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x7629ea1e, w[18], w[18]^w[22])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xec53d43c, w[19], w[19]^w[23])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xd8a7a879, w[20], w[20]^w[24])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xb14f50f3, w[21], w[21]^w[25])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x629ea1e7, w[22], w[22]^w[26])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xc53d43ce, w[23], w[23]^w[27])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x8a7a879d, w[24], w[24]^w[28])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x14f50f3b, w[25], w[25]^w[29])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x29ea1e76, w[26], w[26]^w[30])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x53d43cec, w[27], w[27]^w[31])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xa7a879d8, w[28], w[28]^w[32])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x4f50f3b1, w[29], w[29]^w[33])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x9ea1e762, w[30], w[30]^w[34])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x3d43cec5, w[31], w[31]^w[35])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x7a879d8a, w[32], w[32]^w[36])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xf50f3b14, w[33], w[33]^w[37])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xea1e7629, w[34], w[34]^w[38])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xd43cec53, w[35], w[35]^w[39])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xa879d8a7, w[36], w[36]^w[40])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x50f3b14f, w[37], w[37]^w[41])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xa1e7629e, w[38], w[38]^w[42])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x43cec53d, w[39], w[39]^w[43])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x879d8a7a, w[40], w[40]^w[44])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x0f3b14f5, w[41], w[41]^w[45])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x1e7629ea, w[42], w[42]^w[46])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x3cec53d4, w[43], w[43]^w[47])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x79d8a7a8, w[44], w[44]^w[48])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xf3b14f50, w[45], w[45]^w[49])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xe7629ea1, w[46], w[46]^w[50])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xcec53d43, w[47], w[47]^w[51])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x9d8a7a87, w[48], w[48]^w[52])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x3b14f50f, w[49], w[49]^w[53])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x7629ea1e, w[50], w[50]^w[54])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xec53d43c, w[51], w[51]^w[55])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xd8a7a879, w[52], w[52]^w[56])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xb14f50f3, w[53], w[53]^w[57])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x629ea1e7, w[54], w[54]^w[58])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xc53d43ce, w[55], w[55]^w[59])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x8a7a879d, w[56], w[56]^w[60])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x14f50f3b, w[57], w[57]^w[61])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x29ea1e76, w[58], w[58]^w[62])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x53d43cec, w[59], w[59]^w[63])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0xa7a879d8, w[60], w[60]^w[64])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x4f50f3b1, w[61], w[61]^w[65])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x9ea1e762, w[62], w[62]^w[66])
	aa, bb, cc, dd, ee, ff, gg, hh = CFRound2(aa, bb, cc, dd, ee, ff, gg, hh, 0x3d43cec5, w[63], w[63]^w[67])

	v[rA] ^= aa
	v[rB] ^= bb
	v[rC] ^= cc
	v[rD] ^= dd
	v[rE] ^= ee
	v[rF] ^= ff
	v[rG] ^= gg
	v[rH] ^= hh
}
