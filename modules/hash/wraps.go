package hash

import (
	"hash"
	"io"

	"golang.org/x/crypto/blake2s"
)

// hashWrapForStandard wraps a standard hash function with fixed output size and no key requirement
func hashWrapForStandard[T hash.Hash](f func() T) func(size int, key []byte) (Hash, error) {
	return func(size int, key []byte) (Hash, error) {
		return f(), nil
	}
}

func hashWrapForFixedLengthKeyed(f func(key []byte) (hash.Hash, error)) func(size int, key []byte) (Hash, error) {
	return func(size int, key []byte) (Hash, error) {
		return f(key)
	}
}

func xofWrapForStandard[T hash.XOF](f func() T) func(size int, key []byte) (XOF, error) {
	return func(_ int, _ []byte) (XOF, error) {
		return f(), nil
	}
}

type xofNoBlockSize interface {
	io.Writer
	io.Reader
	Reset()
}

type xofNoBlockSizeWrap[T xofNoBlockSize] struct {
	lessXOF T
}

func newBlake2xsXOF(size int, key []byte) (XOF, error) {
	xof, err := blake2s.NewXOF(uint16(size), key)
	if err != nil {
		return nil, err
	}

	return &xofNoBlockSizeWrap[blake2s.XOF]{lessXOF: xof}, nil
}

func newBlake2xbXOF(size int, key []byte) (XOF, error) {
	xof, err := blake2s.NewXOF(uint16(size), key)
	if err != nil {
		return nil, err
	}

	return &xofNoBlockSizeWrap[blake2s.XOF]{lessXOF: xof}, nil
}

func (x *xofNoBlockSizeWrap[T]) Reset() {
	x.lessXOF.Reset()
}

func (x *xofNoBlockSizeWrap[T]) Read(p []byte) (int, error) {
	return x.lessXOF.Read(p)
}

func (x *xofNoBlockSizeWrap[T]) Write(p []byte) (int, error) {
	return x.lessXOF.Write(p)
}

func (x *xofNoBlockSizeWrap[T]) BlockSize() int {
	return 64
}
