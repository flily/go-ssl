package hash

import (
	"strings"
	"testing"

	"bytes"
	"crypto/sha1"
	"crypto/sha3"

	"golang.org/x/crypto/blake2s"
)

func TestAlgorithmInfoInvalid(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("expect panic for invalid algorithm info, but did not get one")
		}

		err, ok := r.(error)
		if !ok {
			t.Fatalf("expect panic with error, got %v", r)
		}

		if !strings.Contains(err.Error(), "unsupported algorithm") {
			t.Fatalf("expect panic with 'unsupported algorithm', got %v", err)
		}
	}()

	_ = Invalid.Info()

	t.Fatalf("codes above should panic and not reach here")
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
	_ = Invalid.Sum(data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumXOFInvalid(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("expect panic for invalid XOF algorithm, but did not get one")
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
	_ = Invalid.SumXOF(data, 128)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumOnSHA1(t *testing.T) {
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

func TestAlgorithmXOFSumOnShake128(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	length := 32

	got := SHAKE128.SumXOF(data, length)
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
	_ = SHAKE128.Sum(data)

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
	_ = SHA1.SumXOF(data, 32)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmKeyedSumOnBlake2s256(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")

	got, err := BLAKE2S_256.KeyedSum(key, data)
	if err != nil {
		t.Fatalf("BLAKE2S_256.KeyedSum() error = %v", err)
	}

	hB2s, err := blake2s.New256(key)
	if err != nil {
		t.Fatalf("blake2s.New256() error = %v", err)
	}
	_, _ = hB2s.Write(data)
	exp := hB2s.Sum(nil)

	if !bytes.Equal(got, exp) {
		t.Errorf("BLAKE2S_256.KeyedSum() = %x, want %x", got, exp)
	}
}
