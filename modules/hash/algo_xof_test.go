package hash

import (
	"testing"

	"bytes"
	"crypto/sha3"
)

func TestAlgorithmSumXOFInvalid(t *testing.T) {
	defer shouldPanic(t, "unsupported algorithm")

	data := []byte("lorem ipsum dolor sit amet")
	_ = Invalid.SumXOF(32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumXOFOnShake128(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	length := 32

	got := SHAKE128.SumXOF(length, data)
	if len(got) != length {
		t.Errorf("expected sum length %d, got %d", length, len(got))
	}

	exp := sha3.SumSHAKE128(data, length)
	if !bytes.Equal(got, exp) {
		t.Errorf("expected sum %x, got %x", exp, got)
	}
}

func TestAlgorithmSumXOFOnHashSHA1(t *testing.T) {
	defer shouldPanic(t, "does not implement as XOF")

	data := []byte("lorem ipsum dolor sit amet")
	_ = SHA1.SumXOF(32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumXOFOnKeyedBlake2s128(t *testing.T) {
	defer shouldPanic(t, "does not implement as XOF")

	data := []byte("lorem ipsum dolor sit amet")
	_ = BLAKE2S_128.SumXOF(32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumXOFOnKeyedBlake2b(t *testing.T) {
	defer shouldPanic(t, "does not implement as XOF")

	data := []byte("lorem ipsum dolor sit amet")
	_ = BLAKE2B.SumXOF(32, data)

	t.Fatalf("codes above should panic and not reach here")
}
