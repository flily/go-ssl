package hash

// Range represents the valid range of output sizes for a hash algorithm.
// Min and Max define the inclusive bounds of the range.
// A negative value indicates an unlimited range.
type Range struct {
	Min int
	Max int
}

func NewRange(min, max int) Range {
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

func (r Range) IsFixed() bool {
	return r.Max > 0 && r.Min == r.Max
}

func (r Range) IsUnlimited() bool {
	return r.Min < 0 && r.Max < 0
}

func (r Range) Contains(size int) bool {
	if r.IsUnlimited() {
		return true
	}
	return r.Min <= size && size <= r.Max
}
