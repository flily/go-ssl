package hash

import (
	"hash"
	"testing"

	"bytes"
	"crypto/sha1"
)

func TestHashAlgorithmSum(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	got := SHA1.Sum(data)
	exp := sha1.Sum(data)
	if !bytes.Equal(got, exp[:]) {
		t.Errorf("SHA1.Sum() = %x, want %x", got, exp)
	}
}

func TestHashAlgorithmSumInvalid(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	crashed := false

	defer func() {
		if r := recover(); r != nil {
			crashed = true
		}

		if !crashed {
			t.Errorf("HashInvalid.Sum() did not panic")
		}
	}()

	got := HashInvalid.Sum(data)
	if got != nil {
		t.Errorf("HashInvalid.Sum() = %v, want %v", got, nil)
	}
}

func TestHashAlgorithmInfoValid(t *testing.T) {
	if SHA1.Name() != "SHA-1" {
		t.Errorf("SHA1.Name() = %s, want %s", SHA1.Name(), "SHA-1")
	}

	if SHA1.BlockSize() != 64 {
		t.Errorf("SHA1.BlockSize() = %d, want %d", SHA1.BlockSize(), 64)
	}

	if SHA1.Size() != NewFixedRange(20) {
		t.Errorf("SHA1.Size() = %v, want %v", SHA1.Size(), NewFixedRange(20))
	}
}

func TestHashAlgorithmInfoInvalid(t *testing.T) {
	if HashInvalid.Name() != "unknown" {
		t.Errorf("HashInvalid.Name() = %s, want %s", HashInvalid.Name(), "unknown")
	}

	if HashInvalid.BlockSize() != 0 {
		t.Errorf("HashInvalid.BlockSize() = %d, want %d", HashInvalid.BlockSize(), 0)
	}

	if HashInvalid.Size() != NewFixedRange(0) {
		t.Errorf("HashInvalid.Size() = %v, want %v", HashInvalid.Size(), NewFixedRange(0))
	}
}

func TestHashRegister(t *testing.T) {
	h := HashInvalid - 1
	if CheckHashRegistered(h) {
		t.Errorf("Hash %v should not be registered", h)
	}

	RegisterHashAlgorithm(h, AlgorithmInfo[hash.Hash]{
		Name:      "TestHash",
		BlockSize: 64,
		Size:      NewFixedRange(32),
		New:       hashWrap(sha1.New),
	})

	if !CheckHashRegistered(h) {
		t.Errorf("Hash %v should be registered", h)
	}

	if h.Name() != "TestHash" {
		t.Errorf("h.Name() = %s, want %s", h.Name(), "TestHash")
	}

	if h.BlockSize() != 64 {
		t.Errorf("h.BlockSize() = %d, want %d", h.BlockSize(), 64)
	}

	if h.Size() != NewFixedRange(32) {
		t.Errorf("h.Size() = %v, want %v", h.Size(), NewFixedRange(32))
	}
}
