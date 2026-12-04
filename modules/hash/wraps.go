package hash

import (
	"hash"
)

// wrap for standard hash functions
func hashWrap[T hash.Hash](f func() T) func(size int) (Hash, error) {
	return func(_ int) (Hash, error) {
		return f(), nil
	}
}

// wrap for standard XOF functions
func xofWrap[T hash.XOF](f func() T) func(size int) hash.XOF {
	return func(_ int) hash.XOF {
		return f()
	}
}

func blakeFixedKeyedAsUnkeyed(f func(key []byte) (hash.Hash, error)) func(size int) (Hash, error) {
	return func(_ int) (Hash, error) {
		return f(nil)
	}
}

func blakeKeyedAsUnkeyed(f func(size int, key []byte) (hash.Hash, error)) func(size int) (Hash, error) {
	return func(size int) (Hash, error) {
		return f(size, nil)
	}
}
func blakeKeyedHashWithSize(f func(key []byte) (hash.Hash, error)) func(size int, key []byte) (Hash, error) {
	return func(_ int, key []byte) (Hash, error) {
		return f(key)
	}
}
