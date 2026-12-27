package des

import (
	"testing"
)

func TestBitsLeftShift(t *testing.T) {
	input := "01001 01110"
	bits := NewBitsFromBinaryString(input)
	bits.LeftShift()

	expected := "10010 11100"
	got := bits.ToGroupString(5)
	if got != expected {
		t.Errorf("expected %s, got %s", expected, got)
	}
}

func TestBitsLeftShiftPartialGroup(t *testing.T) {
	input := "01001 01110"
	bits := NewBitsFromBinaryString(input)
	bits[0:5].LeftShift()

	expected := "10010 01110"
	got := bits.ToGroupString(5)
	if got != expected {
		t.Errorf("expected %s, got %s", expected, got)
	}
}
