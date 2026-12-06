package hash

import (
	"testing"

	"bytes"
	"strings"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
)

func TestAlgorithmKeyedSumWithSizeInvalid(t *testing.T) {
	defer shouldPanic(t, "unsupported algorithm")

	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	size := 32

	_, _ = Invalid.KeyedSumWithSize(key, size, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmKeyedSumWithSizeOnBlake2s256(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	size := 32

	got, err := BLAKE2S_256.KeyedSumWithSize(key, size, data)
	if err != nil {
		t.Fatalf("BLAKE2S_256.KeyedSumWithSize() error = %v", err)
	}

	hB2s, err := blake2s.New256(key)
	if err != nil {
		t.Fatalf("blake2s.New() error = %v", err)
	}
	_, _ = hB2s.Write(data)
	exp := hB2s.Sum(nil)

	if !bytes.Equal(got, exp) {
		t.Errorf("BLAKE2S_256.KeyedSumWithSize() = %x, want %x", got, exp)
	}
}

func TestAlgorithmKeyedSumWithSizeOnBlake2b(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	size := 32

	got, err := BLAKE2B.KeyedSumWithSize(key, size, data)
	if err != nil {
		t.Fatalf("BLAKE2B.KeyedSumWithSize() error = %v", err)
	}

	h, err := blake2b.New(size, key)
	if err != nil {
		t.Fatalf("blake2b.New() error = %v", err)
	}
	_, _ = h.Write(data)
	exp := h.Sum(nil)

	if !bytes.Equal(got, exp) {
		t.Errorf("BLAKE2B.KeyedSumWithSize() = %x, want %x", got, exp)
	}
}

func TestAlgorithmKeyedSumWithSizeWrongSizeOnBlake2s256(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	size := 16

	got, err := BLAKE2S_256.KeyedSumWithSize(key, size, data)
	if err == nil {
		t.Fatalf("BLAKE2S_256.KeyedSumWithSize() should return error for unsupported size %d", size)
	}

	if !strings.Contains(err.Error(), "does not support output size 16") {
		t.Fatalf("BLAKE2S_256.KeyedSumWithSize() error = %v, want error containing 'does not support output size'", err)
	}

	if got != nil {
		t.Fatalf("BLAKE2S_256.KeyedSumWithSize() should return nil for unsupported size %d", size)
	}
}

func TestAlgorithmKeyedSumWithSizeOnHashSHA1(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	size := 32

	got, err := SHA1.KeyedSumWithSize(key, size, data)
	if err == nil {
		t.Fatalf("SHA1.KeyedSumWithSize() should return error for keyed hash")
	}

	message := "does not work as keyed hash"
	if !strings.Contains(err.Error(), message) {
		t.Fatalf("expect error with '%s', got %v", message, err)
	}

	if got != nil {
		t.Fatalf("SHA1.KeyedSumWithSize() should return nil for keyed hash")
	}
}

func TestAlgorithmKeyedSumWithSizeOnXOFShake128(t *testing.T) {
	defer shouldPanic(t, "does not implement as hash")

	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	size := 32

	_, _ = SHAKE128.KeyedSumWithSize(key, size, data)

	t.Fatalf("codes above should panic and not reach here")
}
