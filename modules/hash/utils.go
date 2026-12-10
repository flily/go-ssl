package hash

import (
	"fmt"
)

// Range represents the valid range of output sizes for a hash algorithm.
// Min and Max define the inclusive bounds of the range.
// A negative value indicates an unlimited range.
type Range struct {
	Min int
	Max int
}

func NewRange(min int, max int) Range {
	r := Range{
		Min: min,
		Max: max,
	}

	return r
}

func NewFixedRange(size int) Range {
	return NewRange(size, size)
}

func NewUnlimitedRange() Range {
	return NewRange(-1, -1)
}

func NewRangeAtLeast(min int) Range {
	return NewRange(min, -1)
}

func (r Range) IsFixed() bool {
	return r.Max > 0 && r.Min == r.Max
}

func (r Range) IsUnlimited() bool {
	return r.Min < 0 && r.Max < 0
}

func (r Range) IsAtLeast() bool {
	return r.Min > 0 && r.Max < 0
}

func (r Range) Contains(size int) bool {
	if r.IsUnlimited() {
		return true
	}

	if r.IsAtLeast() {
		return size >= r.Min
	}

	return r.Min <= size && size <= r.Max
}

func (r Range) String() string {
	if r.IsUnlimited() {
		return "unlimited"
	}

	if r.IsAtLeast() {
		return fmt.Sprintf(">= %d", r.Min)
	}

	if r.IsFixed() {
		return fmt.Sprintf("%d", r.Min)
	}

	return fmt.Sprintf("[%d-%d]", r.Min, r.Max)
}
