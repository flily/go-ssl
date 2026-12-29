package binconst

import (
	"math/big"
)

func packBits(v *big.Int, bits int) []byte {
	nBytes := (bits + 7) / 8
	if pad := nBytes*8 - bits; pad > 0 {
		v = new(big.Int).Lsh(v, uint(pad))
	}
	buf := make([]byte, nBytes)
	return v.FillBytes(buf)
}
