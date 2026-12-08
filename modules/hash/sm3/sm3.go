package sm3

import (
	"hash"
)

const (
	SM3OutputSize     = 32 // 256 bits
	SM3BlockSize      = 64 // 512 bits
	SM3PaddingMaxSize = 64 - 8 - 1

	constHighOneByte        = 0x80
	TjSmall          uint32 = 0x79cc4519
	TjBig            uint32 = 0x7a879d8a
)

var (
	iv = [SM3OutputSize / 4]uint32{
		0x7380166f,
		0x4914b2b9,
		0x172442d7,
		0xda8a0600,
		0xa96f30bc,
		0x163138aa,
		0xe38dee4d,
		0xb0fb0e4e,
	}
)

// SM3State represents the partial evaluation of checksum.
type SM3State struct {
	Count   uint64
	B       [SM3BlockSize]byte
	V       [SM3OutputSize / 4]uint32
	BOffset int
}

func NewSM3State() *SM3State {
	s := &SM3State{}
	s.Reset()

	return s
}

func (s *SM3State) Reset() {
	s.Count = 0
	clear(s.B[:])
	copy(s.V[:], iv[:])

	s.BOffset = 0
}

func (s *SM3State) Update(data []byte) {
	s.Count += uint64(len(data)) << 3

	start := 0
	if s.BOffset > 0 {
		start = copy(s.B[s.BOffset:], data)
		if s.BOffset+start < SM3BlockSize {
			s.BOffset += start
			return
		}

		CF(s.B[:], s.V[:])
		s.BOffset = 0
	}

	length := len(data)
	for length-start >= SM3BlockSize {
		CF(data[start:start+SM3BlockSize], s.V[:])
		start += SM3BlockSize
	}

	if length-start > 0 {
		copy(s.B[:], data[start:])
		s.BOffset = length - start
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
	if s.BOffset < SM3BlockSize {
		s.B[s.BOffset] = constHighOneByte
		s.BOffset += 1
	}

	if SM3BlockSize-s.BOffset < 8 {
		clear(s.B[s.BOffset:])
		CF(s.B[:], s.V[:])
		s.BOffset = 0
	}

	clear(s.B[s.BOffset:])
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
