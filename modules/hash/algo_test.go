package hash

import (
	"strings"
	"testing"

	"bytes"
	"crypto/sha1"
)

func TestAlgorithmSumWithSHA1(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	got := AlgorithmSHA1.Sum(data)
	exp := sha1.Sum(data)
	if !bytes.Equal(got, exp[:]) {
		t.Errorf("SHA1.Sum() = %x, want %x", got, exp)
	}
}

func TestAlgorithmSumInvalid(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("expect panic for invalid algorithm, but did not get one")
		}

		err, ok := r.(error)
		if !ok {
			t.Fatalf("expect panic with error, got %v", r)
		}

		if !strings.Contains(err.Error(), "unsupported algorithm") {
			t.Fatalf("expect panic with 'unsupported algorithm', got %v", err)
		}
	}()

	data := []byte("lorem ipsum dolor sit amet")
	_ = AlgorithmInvalid.Sum(data)
}
