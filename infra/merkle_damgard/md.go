package merkle_damgard

import (
	"encoding/binary"
	"slices"
)

// StateType represents the underlying integer type used for the hash state.
type StateType interface {
	~uint8 | ~uint16 | ~uint32 | ~uint64
}

// MerkleDamgardTransform defines the compression function signature used in the Merkle-Damgård construction.
type MerkleDamgardTransform[T StateType] func(state []T, block []byte)

// MerkleDamgardContext is the context structure for the Merkle-Damgård hash construction.
// Holding the current state, block buffer, bit count, and compression function.
type MerkleDamgardContext[T StateType] struct {
	Block       []byte
	BitCount    uint64
	States      []T
	Transformer MerkleDamgardTransform[T]
	Endian      Endian

	initialStates []T
}

// NewMerkleDamgardContext creates and initializes a new Merkle-Damgård context.
// blockSize specifies the size of each block processed by the compression function, it will also
// creates a buffer in blockSize for storing the data not yet processed.
// initialStates specifies the initial state of the hash.
// transformer is the compression function used to process each block.
func NewMerkleDamgardContext[T StateType](
	blockSize int, initialStates []T, transformer MerkleDamgardTransform[T],
) *MerkleDamgardContext[T] {
	states := slices.Clone(initialStates)

	ctx := MerkleDamgardContext[T]{
		Block:         make([]byte, blockSize),
		BitCount:      0,
		States:        states,
		Transformer:   transformer,
		Endian:        LittleEndian,
		initialStates: initialStates,
	}

	return &ctx
}

// Reset reinitializes the Merkle-Damgård context to its initial state,
// clearing the block buffer and resetting the bit count.
func (s *MerkleDamgardContext[T]) Reset() {
	s.BitCount = 0
	s.States = slices.Clone(s.initialStates)
	clear(s.Block)
}

func (s *MerkleDamgardContext[T]) BlockSize() int {
	return len(s.Block)
}

func (s *MerkleDamgardContext[T]) Size() int {
	return len(s.States) * s.WordSize()
}

func (s *MerkleDamgardContext[T]) WordSize() int {
	return binary.Size(s.States[0])
}

// Update processes the input data by filling the block buffer
// and invoking the compression function as needed.
func (s *MerkleDamgardContext[T]) Update(data []byte) {
	blockSize := s.BlockSize()
	index := int(s.BitCount>>3) % s.BlockSize()
	s.BitCount += uint64(len(data)) << 3

	start := 0
	if index > 0 {
		start = copy(s.Block[index:], data)
		if index+start < s.BlockSize() {
			return
		}

		s.Transformer(s.States, s.Block)
	}

	for ; start+blockSize <= len(data); start += blockSize {
		s.Transformer(s.States, data[start:start+blockSize])
	}

	remaining := (len(data) - start) % blockSize
	if remaining > 0 {
		copy(s.Block, data[start:])
	}
}

func makePadding(size int) []byte {
	padding := make([]byte, size)
	padding[0] = 0x80
	return padding
}

// Final finalizes the hash computation and returns the resulting digest.
func (s *MerkleDamgardContext[T]) Final() []byte {
	var bits [8]byte
	s.Endian.Put(bits[:], s.BitCount)

	blockSize := s.BlockSize()
	index := int(s.BitCount>>3) % blockSize

	padLen := (2*blockSize - 8) - index
	if index < blockSize-8 {
		padLen = blockSize - 8 - index
	}

	s.Update(makePadding(padLen))
	s.Update(bits[:])

	wordSize := s.WordSize()
	digest := make([]byte, len(s.States)*wordSize)
	for i, state := range s.States {
		s.Endian.Put(digest[i*wordSize:], state)
	}

	return digest
}

func (s *MerkleDamgardContext[T]) Write(data []byte) (int, error) {
	s.Update(data)
	return len(data), nil
}

func (s *MerkleDamgardContext[T]) Clone() *MerkleDamgardContext[T] {
	clone := *s

	// deep copy critical states and buffer.
	clone.States = slices.Clone(s.States)
	clone.Block = slices.Clone(s.Block)

	return &clone
}

func (s *MerkleDamgardContext[T]) Sum(b []byte) []byte {
	clone := s.Clone()
	return append(b, clone.Final()...)
}
