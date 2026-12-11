package hash

import (
	"testing"

	"bytes"
	"crypto/sha3"

	"golang.org/x/crypto/blake2s"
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
	defer shouldPanic(t, "does not work as XOF")

	data := []byte("lorem ipsum dolor sit amet")
	_ = SHA1.SumXOF(32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumXOFOnKeyedBlake2s128(t *testing.T) {
	defer shouldPanic(t, "does not work as XOF")

	data := []byte("lorem ipsum dolor sit amet")
	_ = BLAKE2S_128.SumXOF(32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumXOFOnKeyedBlake2b(t *testing.T) {
	defer shouldPanic(t, "does not work as XOF")

	data := []byte("lorem ipsum dolor sit amet")
	_ = BLAKE2B.SumXOF(32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgorithmSumXOFWithValidOutputSizeOnBlake2xs(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	length := 32

	xof, _ := blake2s.NewXOF(uint16(length), nil)
	_, _ = xof.Write(data)
	exp := make([]byte, length)
	_, _ = xof.Read(exp)

	got := BLAKE2XS.SumXOF(length, data)
	if !bytes.Equal(got, exp) {
		t.Errorf("expected sum %x, got %x", exp, got)
	}
}

func TestAlgorithmSumXOFWithInvalidOutputSizeOnBlake2xs(t *testing.T) {
	defer shouldPanic(t, "does not support output size 1000000, expected [1-65534]")

	data := []byte("lorem ipsum dolor sit amet")
	_ = BLAKE2XS.SumXOF(1000000, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgirhtmSumXOFWithKeyOnUnkeyedXOFShake128(t *testing.T) {
	defer shouldPanic(t, "does not work as keyed XOF")

	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	_ = SHAKE128.KeyedSumXOF(key, 32, data)

	t.Fatalf("codes above should panic and not reach here")
}

func TestAlgortihmKeyedSumXOFWithKeyOnKeyedXOFBlake2xs(t *testing.T) {
	data := []byte("lorem ipsum dolor sit amet")
	key := []byte("secret key")
	length := 128

	xof, _ := blake2s.NewXOF(uint16(length), key)
	_, _ = xof.Write(data)
	exp := make([]byte, length)
	_, _ = xof.Read(exp)

	got := BLAKE2XS.KeyedSumXOF(key, length, data)
	if !bytes.Equal(got, exp) {
		t.Errorf("expected sum %x, got %x", exp, got)
	}
}
