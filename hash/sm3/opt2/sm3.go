package sm3

import (
	"hash"

	"github.com/flily/go-ssl/hash/sm3/consts"
)

const (
	SM3OutputSize     = consts.SM3OutputSize
	SM3BlockSize      = consts.SM3BlockSize
	SM3PaddingMaxSize = consts.SM3PaddingMaxSize

	constHighOneByte = consts.ConstHighOneByte
)

// SM3State represents the partial evaluation of checksum.
type SM3State struct {
	Count uint64
	B     [SM3BlockSize]byte
	V     [SM3OutputSize / 4]uint32
}

func NewSM3State() *SM3State {
	s := &SM3State{}
	s.Reset()

	return s
}

func (s *SM3State) Reset() {
	s.Count = 0
	clear(s.B[:])
	copy(s.V[:], consts.IV[:])
}

func (s *SM3State) Update(data []byte) {
	index := s.Count >> 3
	s.Count += uint64(len(data)) << 3

	start := 0
	if index%SM3BlockSize > 0 {
		start = copy(s.B[index:], data)
		if int(index)+start < SM3BlockSize {
			return
		}

		CF(s.B[:], s.V[:])
	}

	CF(data[start:], s.V[:])

	remain := (len(data) - start) % SM3BlockSize
	if remain > 0 {
		copy(s.B[:], data[start:])
	}
}

func fillUint64(n uint64, target []byte) {
	target[0] = byte(n >> 56)
	target[1] = byte(n >> 48)
	target[2] = byte(n >> 40)
	target[3] = byte(n >> 32)
	target[4] = byte(n >> 24)
	target[5] = byte(n >> 16)
	target[6] = byte(n >> 8)
	target[7] = byte(n >> 0)
}

func fill(block []byte, length uint64) {
	// assume block length is 64 bytes
	offset := length % SM3BlockSize
	block[offset] = constHighOneByte
	fillUint64(length<<3, block[SM3BlockSize-8:])
}

func (s *SM3State) Final() {
	index := (s.Count >> 3) % SM3BlockSize
	if index < SM3BlockSize {
		s.B[index] = constHighOneByte
		index += 1
	}

	if SM3BlockSize-index < 8 {
		clear(s.B[index:])
		CF(s.B[:], s.V[:])
		index = 0
	}

	clear(s.B[index:])
	fillUint64(s.Count, s.B[SM3BlockSize-8:])
	CF(s.B[:], s.V[:])
}

func (s *SM3State) Digest() []byte {
	digest := make([]byte, SM3OutputSize)
	for i := range len(s.V) {
		digest[i*4+0] = byte(s.V[i] >> 24)
		digest[i*4+1] = byte(s.V[i] >> 16)
		digest[i*4+2] = byte(s.V[i] >> 8)
		digest[i*4+3] = byte(s.V[i])
	}

	return digest
}

func (s *SM3State) Write(b []byte) (int, error) {
	s.Update(b)
	return len(b), nil
}

func (s *SM3State) BlockSize() int {
	return SM3BlockSize
}

func (s *SM3State) Size() int {
	return SM3OutputSize
}

func (s *SM3State) Sum(b []byte) []byte {
	// make a copy of the current state to avoid modifying it
	copied := *s

	copied.Final()
	d := copied.Digest()
	return append(b, d...)
}

func New() hash.Hash {
	s := &SM3State{}
	s.Reset()
	return s
}

func Sum(data []byte) []byte {
	var s SM3State
	s.Reset()
	s.Update(data)
	s.Final()

	return s.Digest()
}
