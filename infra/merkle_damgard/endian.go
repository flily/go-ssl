package merkle_damgard

import (
	"encoding/binary"
)

type Endian int

const (
	LittleEndian Endian = iota
	BigEndian
)

func littleEndianPut[T StateType](b []byte, v T) {
	wordSize := binary.Size(v)
	for i := range wordSize {
		b[i] = byte(v >> (8 * i))
	}
}

func littleEndianGet[T StateType](b []byte) T {
	var v T
	wordSize := binary.Size(v)
	for i := range wordSize {
		v |= T(b[i]) << (8 * i)
	}
	return v
}

func bigEndianGet[T StateType](b []byte) T {
	var v T
	wordSize := binary.Size(v)
	for i := range wordSize {
		v |= T(b[i]) << (8 * (wordSize - 1 - i))
	}
	return v
}

func bigEndianPut[T StateType](b []byte, v T) {
	wordSize := binary.Size(v)
	for i := range wordSize {
		b[i] = byte(v >> (8 * (wordSize - 1 - i)))
	}
}

func (e Endian) Put[T StateType](b []byte, v T) {
	switch e {
	case LittleEndian:
		littleEndianPut(b, v)
	case BigEndian:
		bigEndianPut(b, v)
	}
}

func (e Endian) Get[T StateType](b []byte) T {
	var r T
	switch e {
	case LittleEndian:
		r = littleEndianGet[T](b)
	case BigEndian:
		r = bigEndianGet[T](b)
	}

	return r
}
