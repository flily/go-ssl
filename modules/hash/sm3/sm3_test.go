package sm3

import (
	"testing"

	"bytes"
	"crypto/rand"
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
