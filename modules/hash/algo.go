package hash

import (
	"fmt"
)

type Info struct {
	Name         string
	Usage        Usage
	BlockSize    int
	OutputSize   Range
	New          func() Hash
	NewXOF       func() XOF
	NewVariable  func(length int) (Hash, error)
	NewKeyedHash func(key []byte) (Hash, error)
}

type Algorithm int

func (a Algorithm) Info() Info {
	info, ok := algorithmInfo[a]
	if !ok {
		err := fmt.Errorf("unsupported algorithm '%d'", a)
		panic(err)
	}
	return info
}

func (a Algorithm) New() Hash {
	info := a.Info()
	if info.New == nil {
		err := fmt.Errorf("'%s' does not work as fixed-length hash", info.Name)
		panic(err)
	}

	return info.New()
}

func (a Algorithm) NewXOF() XOF {
	info := a.Info()
	if info.NewXOF == nil {
		err := fmt.Errorf("'%s' does not work as XOF", info.Name)
		panic(err)
	}

	return info.NewXOF()
}

func (a Algorithm) NewVariable(length int) (Hash, error) {
	info := a.Info()
	if info.NewVariable == nil {
		err := fmt.Errorf("'%s' does not work as variable-length hash", info.Name)
		panic(err)
	}

	return info.NewVariable(length)
}

func (a Algorithm) BlockSize() int {
	info := a.Info()
	return info.BlockSize
}

func (a Algorithm) OutputSize() Range {
	info := a.Info()
	return info.OutputSize
}

func (a Algorithm) NewKeyedHash(key []byte) (Hash, error) {
	info := a.Info()
	if info.NewKeyedHash == nil {
		err := fmt.Errorf("'%s' does not work as keyed hash", info.Name)
		panic(err)
	}

	return info.NewKeyedHash(key)
}

func (a Algorithm) Sum(data []byte) []byte {
	h := a.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func (a Algorithm) SumXOF(data []byte, length int) []byte {
	xof := a.NewXOF()
	_, _ = xof.Write(data)

	result := make([]byte, length)
	_, _ = xof.Read(result)
	return result
}
