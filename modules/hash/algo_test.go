package hash

import (
	"strings"
	"testing"

	"bytes"
	"crypto/sha1"
	"crypto/sha3"
)

func TestAlgorithmSumWithSHA1(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")

	got := AlgorithmSHA1.Sum(data)
	exp := sha1.Sum(data)
	if !bytes.Equal(got, exp[:]) {
		t.Errorf("SHA1.Sum() = %x, want %x", got, exp)
	}

	if AlgorithmSHA1.BlockSize() != 64 {
		t.Errorf("SHA1.BlockSize() = %d, want %d", AlgorithmSHA1.BlockSize(), 64)
	}

	if AlgorithmSHA1.OutputSize() != NewFixedRange(20) {
		t.Errorf("SHA1.OutputSize() = %v, want %v", AlgorithmSHA1.OutputSize(), NewFixedRange(20))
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

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmXOFSum(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	length := 32

	got := AlgorithmSHAKE128.SumXOF(data, length)
	if len(got) != length {
		t.Errorf("expected sum length %d, got %d", length, len(got))
	}

	exp := sha3.SumSHAKE128(data, length)
	if !bytes.Equal(got, exp) {
		t.Errorf("expected sum %x, got %x", exp, got)
	}
}

func TestAlgorithmXOFUsedAsHash(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("expect panic for using XOF as hash, but did not get one")
		}

		err, ok := r.(error)
		if !ok {
			t.Fatalf("expect panic with error, got %v", r)
		}

		if !strings.Contains(err.Error(), "does not work as fixed-length hash") {
			t.Fatalf("expect panic with 'does not work as fixed-length hash', got %v", err)
		}
	}()

	data := []byte("lorem ipsum dolor sit amet")
	_ = AlgorithmSHAKE128.Sum(data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmHashUsedAsXOF(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("expect panic for using hash as XOF, but did not get one")
		}

		err, ok := r.(error)
		if !ok {
			t.Fatalf("expect panic with error, got %v", r)
		}

		if !strings.Contains(err.Error(), "does not work as XOF") {
			t.Fatalf("expect panic with 'does not work as XOF', got %v", err)
		}
	}()

	data := []byte("lorem ipsum dolor sit amet")
	_ = AlgorithmSHA1.SumXOF(data, 32)

	t.Fatalf("codes above should panic and not reach here")
}
