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

func TestCFStandardVector1(t *testing.T) {
	b := slices.Clone(testvectors.StandardVector1Filled)

	v := make([]uint32, 8)
	copy(v, consts.IV[:])

	CF(b, v)

	compareArrays(t, v[:], testvectors.StandardVector1DigestVector[:])
}
