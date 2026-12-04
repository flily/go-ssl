package hash

import (
	"testing"

	"bytes"
	"crypto/sha1"
)

func TestAlgorithmSumInvalid(t *testing.T) {
	defer shouldPanic(t, "unsupported algorithm")

	data := []byte("lorem ipsum dolor sit amet")
	_ = Invalid.Sum(data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumOnStandardFixedLengthHashSHA1(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	got := SHA1.Sum(data)
	exp := sha1.Sum(data)
	if !bytes.Equal(got, exp[:]) {
		t.Errorf("SHA1.Sum() = %x, want %x", got, exp)
	}

	if SHA1.BlockSize() != 64 {
		t.Errorf("SHA1.BlockSize() = %d, want %d", SHA1.BlockSize(), 64)
	}

	if SHA1.OutputSize() != NewFixedRange(20) {
		t.Errorf("SHA1.OutputSize() = %v, want %v", SHA1.OutputSize(), NewFixedRange(20))
	}
}

func TestAlgorithmSumOnStandardVariableLengthHashBlake2b(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	defer shouldPanic(t, "does not work as fixed-length hash")

	_ = BLAKE2B.Sum(data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumOnXOFSHAKE128(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	defer shouldPanic(t, "does not implement as standard hash")

	_ = SHAKE128.Sum(data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumOnFixedLengthKeyedHashBlake2s128(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	defer shouldPanic(t, "does not implement as standard hash")

	_ = BLAKE2S_128.Sum(data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumOnVariableLengthKeyedHashBlake2b(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	defer shouldPanic(t, "does not work as fixed-length hash")

	_ = BLAKE2B.Sum(data)

	t.Fatalf("codes above should panic and not reach here")
}
