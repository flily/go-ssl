package hash

import (
	"testing"

	"bytes"
	"strings"

	"golang.org/x/crypto/blake2s"
)

func TestAlgorithmKeyedSumOnInvalid(t *testing.T) {
	defer shouldPanic(t, "unsupported algorithm")

	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	_, _ = Invalid.KeyedSum(key, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmKeyedSumOnKeyedHashBlake2s128(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")

	got, err := BLAKE2S_128.KeyedSum(key, data)
	if err != nil {
		t.Fatalf("BLAKE2S_128.KeyedSum() error = %v", err)
	}

	hB2s, err := blake2s.New128(key)
	if err != nil {
		t.Fatalf("blake2s.New() error = %v", err)
	}
	_, _ = hB2s.Write(data)
	exp := hB2s.Sum(nil)

	if !bytes.Equal(got, exp) {
		t.Errorf("BLAKE2S_128.KeyedSumWithSize() = %x, want %x", got, exp)
	}
}

func TestAlgorithmKeyedSumOnKeyedHashBlake2s256(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")

	got, err := BLAKE2S_256.KeyedSum(key, data)
	if err != nil {
		t.Fatalf("BLAKE2S_256.KeyedSum() error = %v", err)
	}

	hB2s, err := blake2s.New256(key)
	if err != nil {
		t.Fatalf("blake2s.New() error = %v", err)
	}
	_, _ = hB2s.Write(data)
	exp := hB2s.Sum(nil)

	if !bytes.Equal(got, exp) {
		t.Errorf("BLAKE2S_256.KeyedSum() = %x, want %x", got, exp)
	}
}

func TestAlgorithmKeyedSumOnVLKeyedBlake2b(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")

	result, err := BLAKE2B.KeyedSum(key, data)
	if err == nil {
		t.Fatalf("BLAKE2B.KeyedSum() should return error for fixed-length keyed hash")
	}

	message := "does not work as fixed-length keyed hash"
	if !strings.Contains(err.Error(), message) {
		t.Fatalf("expect error with '%s', got %v", message, err)
	}

	if result != nil {
		t.Fatalf("BLAKE2B.KeyedSum() should return nil for fixed-length keyed hash")
	}
}

func TestAlgorithmKeyedSumOnHashSHA1(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")

	got, err := SHA1.KeyedSum(key, data)
	if err == nil {
		t.Fatalf("SHA1.KeyedSum() should return error for keyed hash")
	}

	message := "does not work as keyed hash"
	if !strings.Contains(err.Error(), message) {
		t.Fatalf("expect error with '%s', got %v", message, err)
	}

	if got != nil {
		t.Fatalf("SHA1.KeyedSum() should return nil for keyed hash")
	}
}

func TestAlgorithmKeyedSumOnXOFShake128(t *testing.T) {
	defer shouldPanic(t, "does not implement as hash")

	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")

	_, _ = SHAKE128.KeyedSum(key, data)

	t.Fatalf("codes above should panic and not reach here")
}
