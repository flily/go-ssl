package hash

import (
	"hash"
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
