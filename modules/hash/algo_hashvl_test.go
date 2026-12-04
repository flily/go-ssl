package hash

import (
	"testing"

	"bytes"
	"crypto/sha1"
	"strings"

	"golang.org/x/crypto/blake2b"
)

func TestAlgorithmSumWithSizeOnInvalid(t *testing.T) {
	defer shouldPanic(t, "unsupported algorithm")

	data := []byte("lorem ipsum dolor sit amet")
	_, _ = Invalid.SumWithSize(32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumWithSizeOnBlake2b(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	size := 32

	got, err := BLAKE2B.SumWithSize(size, data)
	if err != nil {
		t.Fatalf("BLAKE2B.SumWithSize() error = %v", err)
	}

	h, err := blake2b.New(size, nil)
	if err != nil {
		t.Fatalf("blake2b.New() error = %v", err)
	}
	_, _ = h.Write(data)
	exp := h.Sum(nil)

	if !bytes.Equal(got, exp) {
		t.Errorf("BLAKE2B.SumWithSize() = %x, want %x", got, exp)
	}
}

func TestAlgorithmSumWithSizeOutOfRangeOnBlake2b(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	size := 256

	result, err := BLAKE2B.SumWithSize(size, data)
	if err == nil {
		t.Fatalf("BLAKE2B.SumWithSize() should return error for unsupported size %d", size)
	}

	message := "does not support output size 256"
	if !strings.Contains(err.Error(), message) {
		t.Fatalf("BLAKE2B.SumWithSize() error = %v, want error containing '%s'", err, message)
	}

	if result != nil {
		t.Fatalf("BLAKE2B.SumWithSize() should return nil for unsupported size %d", size)
	}
}

func TestAlgorithmSumWithSizeOnHashSHA1(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	size := 20

	got, err := SHA1.SumWithSize(size, data)
	if err != nil {
		t.Fatalf("SHA1.SumWithSize() error = %v", err)
	}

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

func TestAlgorithmSumWithSizeWrongSizeOnHashSHA1(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	size := 16

	got, err := SHA1.SumWithSize(size, data)
	if err == nil {
		t.Fatalf("SHA1.SumWithSize() should return error for unsupported size %d", size)
	}

	message := "does not support output size 16"
	if !strings.Contains(err.Error(), message) {
		t.Fatalf("SHA1.SumWithSize() error = %v, want error containing '%s'", err, message)
	}

	if got != nil {
		t.Fatalf("SHA1.SumWithSize() should return nil for unsupported size %d", size)
	}
}

func TestAlgorithmSumWithSizeOnXOFShake128(t *testing.T) {
	defer shouldPanic(t, "does not implement as standard hash")

	data := []byte("lorem ipsum dolor sit amet")
	size := 32

	_, _ = SHAKE128.SumWithSize(size, data)

	t.Fatalf("codes above should panic and not reach here")
}
