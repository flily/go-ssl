package sm3

import (
	"testing"

	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"slices"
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
	sm.Update(sv1Message)
	sm.Final()

	compareArrays(t, sm.V[:], sv1DigestVector[:])

	expected := sv1DigestResult
	got := Sum(sv1Message)
	compareArrays(t, got, expected)
}

func TestSM3OnStandardVector1(t *testing.T) {
	sm3 := NewSM3State()

	for _, b := range sv1Message {
		sm3.Update([]byte{b})
	}
	sm3.Final()

	compareArrays(t, sm3.Digest(), sv1DigestResult)
}

func TestSM3HashOnStandardVector1(t *testing.T) {
	h := New()

	if h.BlockSize() != SM3BlockSize {
		t.Fatalf("unexpected block size: got %d, want %d", h.BlockSize(), SM3BlockSize)
	}

	if h.Size() != SM3OutputSize {
		t.Fatalf("unexpected hash size: got %d, want %d", h.Size(), SM3OutputSize)
	}

	h.Write(sv1Message)
	got := h.Sum(nil)
	compareArrays(t, got, sv1DigestResult)
}

func TestSumStandardVector2(t *testing.T) {
	var sm SM3State
	sm.Reset()
	sm.Update(sv2Message)
	sm.Final()

	compareArrays(t, sm.V[:], sv2DigestV[:])

	expected := sv2DigestResult
	got := Sum(sv2Message)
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

	h.Write(sv2Message)
	got := h.Sum(nil)
	compareArrays(t, got, sv2DigestResult)
}

func TestSM3OnStandardVector2(t *testing.T) {
	sm3 := NewSM3State()

	for _, b := range sv2Message {
		sm3.Update([]byte{b})
	}
	sm3.Final()

	compareArrays(t, sm3.Digest(), sv2DigestResult)
}

func TestSM3OnTestVector1(t *testing.T) {
	sm3 := NewSM3State()

	sm3.Update(tv1Message)
	sm3.Final()

	compareArrays(t, sm3.Digest(), tv1DigestResult)
}

func TestSM3OnTestVector2(t *testing.T) {
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(tv2Seed)
	rounds := 160
	buf := make([]byte, tv2Length/rounds)

	if tv2Length%rounds != 0 {
		t.Fatalf("tv2Length must be divisible by rounds")
	}

	sm3 := NewSM3State()
	for range rounds {
		_, _ = xof.Read(buf)
		sm3.Update(buf)
	}
	sm3.Final()

	compareArrays(t, sm3.Digest(), tv2DigestResult)
}

func BenchmarkSumStandardVector1(b *testing.B) {
	b.ReportAllocs()

	msg := slices.Clone(sv1Message)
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
