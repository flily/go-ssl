package sm3

import (
	"testing"

	"fmt"
	"slices"
	"strings"

	"github.com/flily/go-ssl/hash/sm3/consts"
	"github.com/flily/go-ssl/hash/sm3/testvectors"
)

func makeHexArray[T interface{ uint32 | uint8 }](column int, arr []T, marks map[int]struct{}) string {
	lines := make([]string, 0, (len(arr)+column-1)/column)

	for i := 0; i < len(arr); i += column {
		parts := make([]string, 0, column+1)

		parts = append(parts, fmt.Sprintf("[ %4d ]      ", i))

		for j := 0; j < column && i+j < len(arr); j++ {
			if _, ok := marks[i+j]; ok {
				parts = append(parts, fmt.Sprintf("<%08x>", arr[i+j]))
			} else {
				parts = append(parts, fmt.Sprintf(" %08x ", arr[i+j]))
			}
		}

		lines = append(lines, strings.Join(parts, "  "))
	}

	return strings.Join(lines, "\n")
}

func compareArrays[T interface{ uint32 | uint8 }](t *testing.T, got []T, expected []T) {
	t.Helper()

	if len(got) != len(expected) {
		t.Fatalf("array length mismatch expected %d, got %d", len(expected), len(got))
	}

	if slices.Equal(got, expected) {
		return
	}

	marks := make(map[int]struct{})
	for i := range got {
		if got[i] != expected[i] {
			marks[i] = struct{}{}
		}
	}

	t.Errorf("expect:\n%s", makeHexArray(8, expected, marks))
	t.Errorf("got:\n%s", makeHexArray(8, got, marks))
	t.Fail()
}

func TestExpandStandardVector1(t *testing.T) {
	b := slices.Clone(testvectors.StandardVector1Filled)

	var w [68]uint32
	var wp [64]uint32
	Expand(b, &w, &wp)

	compareArrays(t, w[:], testvectors.StandardVector1ExpandedW[:])
	compareArrays(t, wp[:], testvectors.StandardVector1ExpandedWP[:])
}

func TestCFStandardVector1(t *testing.T) {
	b := slices.Clone(testvectors.StandardVector1Filled)

	v := make([]uint32, 8)
	copy(v, consts.IV[:])

	CF(b, v)

	compareArrays(t, v[:], testvectors.StandardVector1DigestVector[:])
}

func TestExpandStandardVector2(t *testing.T) {
	b := slices.Clone(testvectors.StandardVector2Filled)

	var w1 [68]uint32
	var wp1 [64]uint32
	Expand(b[:64], &w1, &wp1)

	compareArrays(t, w1[:], testvectors.StandardVector2ExpandedW1[:])
	compareArrays(t, wp1[:], testvectors.StandardVector2ExpandedWP1[:])

	var w2 [68]uint32
	var wp2 [64]uint32
	Expand(b[64:], &w2, &wp2)

	compareArrays(t, w2[:], testvectors.StandardVector2ExpandedW2[:])
	compareArrays(t, wp2[:], testvectors.StandardVector2ExpandedWP2[:])
}
