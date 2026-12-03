package hash

import (
	"hash"
)

// wrap for standard hash functions
func hashWrap[T hash.Hash](f func() T) func() hash.Hash {
	return func() hash.Hash {
		return f()
	}
}

// wrap for standard XOF functions
func xofWrap[T hash.XOF](f func() T) func() hash.XOF {
	return func() hash.XOF {
		return f()
	}
}

func blakeKeyedHashWithSize(f func(key []byte) (hash.Hash, error)) func(size int, key []byte) (hash.Hash, error) {
	return func(_ int, key []byte) (hash.Hash, error) {
		return f(key)
	}
}

func blakeKeyedHashAsNormal(f func(key []byte) (hash.Hash, error)) func() hash.Hash {
	return func() hash.Hash {
		h, _ := f(nil)
		return h
	}
}

func blakeVariableWrap(f func(size int, key []byte) (hash.Hash, error)) func(size int) (hash.Hash, error) {
	return func(size int) (hash.Hash, error) {
		return f(size, nil)
	}
}
