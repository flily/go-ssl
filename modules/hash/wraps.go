package hash

import (
	"hash"
)

func fixedNotSupported[T hash.Hash]() T {
	panic("fixed size not supported")
}

func variableNotSupported[T hash.Hash](_ int) (T, error) {
	panic("variable size not supported")
}

// wrap for standard hash functions
func hashWrap[T hash.Hash](f func() T) func() hash.Hash {
	return func() hash.Hash {
		return f()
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
