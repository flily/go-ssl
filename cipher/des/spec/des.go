package des

import (
	"github.com/flily/go-ssl/cipher/des/consts"
)

const (
	BlockSize = consts.BlockSize
)

func KeyFrom8BitBytes(bytes []byte) [64]Bit {
	if len(bytes) < 8 {
		panic("Key must be at least 8 bytes")
	}

	var key [64]Bit
	for i := range 8 {
		for j := range 8 {
			key[i*8+j] = ToBit((bytes[i] & (1 << (7 - uint(j)))))
		}
	}

	return key
}

func GenerateSubkeys(key [64]Bit) DESSubKeys {
	var subkeys DESSubKeys

	input := Bits(key[:]).Clone()
	k := input.MapTo(consts.PC1[:])

	for i := range 16 {
		k[:28].LeftShiftN(consts.Shifts[i])
		k[28:].LeftShiftN(consts.Shifts[i])

		ki := k.MapTo(consts.PC2[:])
		copy(subkeys[i][:], ki)
	}

	return subkeys
}

func SBoxSubstitution(input Bits, sBox [8][4][16]int) Bits {
	result := make(Bits, 32)
	for i := range 8 {
		x := input.PickBits(6*i, 6*i+5)
		y := input.PickBits(6*i+1, 6*i+2, 6*i+3, 6*i+4)
		r := sBox[i][x][y]
		result[i*4+0] = ToBit(r & 0x08)
		result[i*4+1] = ToBit(r & 0x04)
		result[i*4+2] = ToBit(r & 0x02)
		result[i*4+3] = ToBit(r & 0x01)
	}

	return result
}

type DESSubKeys [16][48]Bit

type DESKeys struct {
	Subkeys DESSubKeys
}

func NewDES(key []byte) *DESKeys {
	des := &DESKeys{}

	k := KeyFrom8BitBytes(key)
	des.Subkeys = GenerateSubkeys(k)

	return des
}

func (k *DESKeys) EncryptBlock(block Bits) Bits {
	if len(block) != 64 {
		panic("block must be 64 bits")
	}

	start := block.MapTo(consts.IP[:])
	l, r := start[:32], start[32:]

	for i := range 16 {
		// f(R, K)
		e48 := r.MapTo(consts.E[:])
		k48 := k.Subkeys[i][:]
		rk48 := e48.Xor(k48)
		s32 := SBoxSubstitution(rk48, consts.S)
		p32 := s32.MapTo(consts.P[:])

		l, r = r, l.Xor(p32)
	}

	final := append(r, l...)
	return final.MapTo(consts.IPInvert[:])
}

func (k *DESKeys) BlockSize() int {
	return BlockSize
}

func (k *DESKeys) Encrypt(dst []byte, src []byte) {
	if len(dst) < 8 || len(src) < 8 {
		panic("src and dst must be at least 8 bytes")
	}

	block := NewBitsFromBytes(src)
	enc := k.EncryptBlock(block)
	copy(dst, enc.To8BitBytes())
}

func (k *DESKeys) DecryptBlock(block Bits) Bits {
	if len(block) != 64 {
		panic("block must be 64 bits")
	}

	start := block.MapTo(consts.IP[:])
	l, r := start[:32], start[32:]

	for i := range 16 {
		// f(R, K)
		e48 := r.MapTo(consts.E[:])
		k48 := k.Subkeys[15-i][:]
		rk48 := e48.Xor(k48)
		s32 := SBoxSubstitution(rk48, consts.S)
		p32 := s32.MapTo(consts.P[:])

		l, r = r, l.Xor(p32)
	}

	final := append(r, l...)
	return final.MapTo(consts.IPInvert[:])
}

func (k *DESKeys) Decrypt(dst []byte, src []byte) {
	if len(dst) < 8 || len(src) < 8 {
		panic("src and dst must be at least 8 bytes")
	}

	block := NewBitsFromBytes(src)
	dec := k.DecryptBlock(block)
	copy(dst, dec.To8BitBytes())
}
