package hash

type HashOption struct {
	OutputSize int
	Key        []byte
	XOF        bool
}

func XOFMode() HashOption {
	o := HashOption{
		XOF: true,
	}

	return o
}

func WithSize(size int) HashOption {
	o := HashOption{
		OutputSize: size,
	}

	return o
}

func WithKey(key []byte) HashOption {
	o := HashOption{
		Key: key,
	}

	return o
}

func (o *HashOption) WithSize(size int) *HashOption {
	o.OutputSize = size
	return o
}

func (o *HashOption) WithKey(key []byte) *HashOption {
	o.Key = key
	return o
}

func (o *HashOption) XOFMode() *HashOption {
	o.XOF = true
	return o
}
