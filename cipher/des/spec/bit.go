package des

import (
	"encoding/hex"
	"slices"
	"strings"
)

// Bit represents a single bit (0 or 1) in DES.
type Bit uint8

const (
	Bit0 Bit = 0
	Bit1 Bit = 1
)

func ToBit[T ~uint8 | ~int](v T) Bit {
	if v == 0 {
		return Bit0
	}
	return Bit1
}

// Bits holds a slice of Bit values.
// Bits is designed for easier manipulation and debugging for bit sequences.
// Performance is not optimized.
type Bits []Bit

func NewBitsFromBinaryString(s string) Bits {
	bits := make(Bits, 0, len(s))

	for _, c := range s {
		switch c {
		case '0':
			bits = append(bits, Bit0)
		case '1':
			bits = append(bits, Bit1)
		case ' ':
		// Ignore spaces

		default:
			panic("invalid character in bit string")
		}
	}

	return bits
}

func NewBitsFromBytes(bytes []byte) Bits {
	bits := make(Bits, 0, len(bytes)*8)
	for _, b := range bytes {
		for i := 7; i >= 0; i-- {
			bits = append(bits, ToBit((b>>uint(i))&1))
		}
	}
	return bits
}

func (b Bits) Len() int {
	return len(b)
}

func (b Bits) LeftShift() {
	b.LeftShiftN(1)
}

func (b Bits) LeftShiftN(n int) {
	ns := n % len(b)
	buf := make(Bits, ns)
	copy(buf, b)

	for i := 0; i+ns < len(b); i += 1 {
		b[i] = b[i+ns]
	}

	copy(b[len(b)-ns:], buf[:ns])
}

func (b Bits) ToGroupString(groupSize int) string {
	if groupSize <= 0 {
		groupSize = len(b)
	}

	parts := make([]string, 0, (len(b)+groupSize-1)/groupSize)
	for i := 0; i < len(b); i += groupSize {
		part := make([]rune, 0, groupSize)
		for j := 0; j < groupSize && i+j < len(b); j++ {
			part = append(part, '0'+rune(b[i+j]))
		}

		parts = append(parts, string(part))
	}

	return strings.Join(parts, " ")
}

func (b Bits) String() string {
	return b.ToGroupString(-1)
}

func (b Bits) ToHexString(groupSize int) string {
	bin := b.To8BitBytes()
	h := hex.EncodeToString(bin)

	if groupSize <= 0 || groupSize > len(h) {
		groupSize = len(h)
	}

	parts := make([]string, 0, (len(h)+groupSize-1)/groupSize)
	for i := 0; i < len(h); i += groupSize {
		end := min(i+groupSize, len(h))
		parts = append(parts, h[i:end])
	}

	return strings.Join(parts, " ")
}

func (b Bits) To8BitBytes() []byte {
	result := make([]byte, (len(b)+7)/8)
	for i := 0; i < len(b); i += 8 {
		r := byte(0)
		for j := 0; j < 8 && i+j < len(b); j++ {
			r |= byte(b[i+j]) << (7 - uint(j))
		}

		result[i/8] = r
	}

	return result
}

func (b Bits) Clone() Bits {
	return slices.Clone(b)
}

// MapTo returns a new Bits instance where each bit is selected from the original
// Bits according to the indices specified in next.
func (b Bits) MapTo(next []int) Bits {
	result := make(Bits, len(next))
	for i, index := range next {
		result[i] = b[index-1]
	}

	return result
}

func (b Bits) Map(next []int) Bits {
	r := b.MapTo(next)
	copy(b, r)
	return b
}

// Xor returns a new Bits instance where each bit is the result of XORing
// the corresponding bits of b and o.
func (b Bits) XorTo(o Bits) Bits {
	l := min(len(b), len(o))
	result := make(Bits, l)
	for i := range l {
		result[i] = b[i] ^ o[i]
	}

	return result
}

func (b Bits) Xor(o Bits) Bits {
	r := b.XorTo(o)
	copy(b, r)
	return b
}

func (b Bits) PickBits(indices ...int) int {
	result := 0
	for _, index := range indices {
		result = (result << 1) | int(b[index])
	}

	return result
}
