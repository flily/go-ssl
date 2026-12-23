package sm3

import (
	"testing"

	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"slices"

	"github.com/flily/go-ssl/hash/sm3/testvectors"
)

func TestFill(t *testing.T) {
	length := uint64(3)
	data := []byte{
		'a', 'b', 'c', 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
	}

	if len(data) != SM3BlockSize {
		t.Fatalf("data length is not equal to SM3 block size")
	}

	fill(data, length)
	expected := []byte{
		0x61, 0x62, 0x63, 0x80, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
	}

	if !bytes.Equal(data, expected) {
		t.Fatalf("fill function did not produce expected result")
	}
}

func TestSumStandardVector1(t *testing.T) {
	var sm SM3State
	sm.Reset()
	sm.Update(testvectors.StandardVector1Message)
	sm.Final()

	compareArrays(t, sm.V[:], testvectors.StandardVector1DigestVector[:])

	expected := testvectors.StandardVector1DigestResult
	got := Sum(testvectors.StandardVector1Message)
	compareArrays(t, got, expected)
}

func TestSM3OnStandardVector1(t *testing.T) {
	sm3 := NewSM3State()

	for _, b := range testvectors.StandardVector1Message {
		sm3.Update([]byte{b})
	}
	sm3.Final()

	compareArrays(t, sm3.Digest(), testvectors.StandardVector1DigestResult)
}

func TestSM3HashOnStandardVector1(t *testing.T) {
	h := New()

	if h.BlockSize() != SM3BlockSize {
		t.Fatalf("unexpected block size: got %d, want %d", h.BlockSize(), SM3BlockSize)
	}

	if h.Size() != SM3OutputSize {
		t.Fatalf("unexpected hash size: got %d, want %d", h.Size(), SM3OutputSize)
	}

	h.Write(testvectors.StandardVector1Message)
	got := h.Sum(nil)
	compareArrays(t, got, testvectors.StandardVector1DigestResult)
}

func TestSumStandardVector2(t *testing.T) {
	var sm SM3State
	sm.Reset()
	sm.Update(testvectors.StandardVector2Message)
	sm.Final()

	compareArrays(t, sm.V[:], testvectors.StandardVector2DigestVector[:])

	expected := testvectors.StandardVector2DigestResult
	got := Sum(testvectors.StandardVector2Message)
	compareArrays(t, got, expected)
}

func TestSM3HashOnStandardVector2(t *testing.T) {
	h := New()

	if h.BlockSize() != SM3BlockSize {
		t.Fatalf("unexpected block size: got %d, want %d", h.BlockSize(), SM3BlockSize)
	}

	if h.Size() != SM3OutputSize {
		t.Fatalf("unexpected hash size: got %d, want %d", h.Size(), SM3OutputSize)
	}

	h.Write(testvectors.StandardVector2Message)
	got := h.Sum(nil)
	compareArrays(t, got, testvectors.StandardVector2DigestResult)
}

func TestSM3OnStandardVector2(t *testing.T) {
	sm3 := NewSM3State()

	for _, b := range testvectors.StandardVector2Message {
		sm3.Update([]byte{b})
	}
	sm3.Final()

	compareArrays(t, sm3.Digest(), testvectors.StandardVector2DigestResult)
}

func TestSM3OnTestVector1(t *testing.T) {
	sm3 := NewSM3State()

	sm3.Update(testvectors.TestVector1Message)
	sm3.Final()

	compareArrays(t, sm3.Digest(), testvectors.TestVector1DigestResult)
}

func TestSM3OnTestVector2(t *testing.T) {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(testvectors.TestVector2Seed)
	rounds := 160
	buf := make([]byte, testvectors.TestVector2Length/rounds)

	if testvectors.TestVector2Length%rounds != 0 {
		t.Fatalf("tv2Length must be divisible by rounds")
	}

	sm3 := NewSM3State()
	for range rounds {
		_, _ = xof.Read(buf)
		sm3.Update(buf)
	}
	sm3.Final()

	compareArrays(t, sm3.Digest(), testvectors.TestVector2DigestResult)
}

func BenchmarkSumStandardVector1(b *testing.B) {
	b.ReportAllocs()

	msg := slices.Clone(testvectors.StandardVector1Message)
	for b.Loop() {
		_ = Sum(msg)
	}
}

func BenchmarkSM3Long(b *testing.B) {
	b.ReportAllocs()

	msg := make([]byte, 1024*1024*100)
	_, _ = rand.Read(msg)

	for b.Loop() {
		_ = Sum(msg)
	}
}
