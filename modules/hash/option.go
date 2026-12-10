package hash

import (
	"fmt"
)

type HashOption struct {
	OutputSize int
	Key        []byte
}

func DefaultHashOption() *HashOption {
	o := &HashOption{
		OutputSize: -1,  // negative to unspecified
		Key:        nil, // nil means no key is set
	}

	return o
}

// WithSize creates a new HashOption with the specified output size.
// A zero or negative value indicates that the output size is unspecified.
func WithSize(size int) *HashOption {
	return DefaultHashOption().
		WithSize(size)
}

// WithKey creates a new HashOption with the specified key.
// A nil value indicates that no key is set.
func WithKey(key []byte) *HashOption {
	return DefaultHashOption().
		WithKey(key)
}

func (o *HashOption) WithSize(size int) *HashOption {
	o.OutputSize = size
	return o
}

func (o *HashOption) IsOutputSizeSpecified() bool {
	return o.OutputSize > 0
}

func (o *HashOption) WithKey(key []byte) *HashOption {
	o.Key = key
	return o
}

func (o *HashOption) HashKey() bool {
	return o.Key != nil
}

func (o *HashOption) Join(other *HashOption) *HashOption {
	if other.OutputSize > 0 {
		if o.OutputSize > 0 {
			err := fmt.Errorf("conflicting output sizes %d, set to %d before", o.OutputSize, other.OutputSize)
			panic(err)
		}

		o.OutputSize = other.OutputSize
	}

	if other.Key != nil {
		if o.Key != nil {
			err := fmt.Errorf("conflicting keys set")
			panic(err)
		}

		o.Key = other.Key
	}

	return o
}

func JoinOptions(opts ...*HashOption) *HashOption {
	o := DefaultHashOption()
	for _, opt := range opts {
		o = o.Join(opt)
	}

	return o
}
