package hash

import (
	"fmt"
)

type Info struct {
	Name        string
	Usage       Usage
	BlockSize   int
	OutputSize  Range
	New         func() Hash
	NewXOF      func() XOF
	NewVariable func(length int) (Hash, error)
	NewKeyed    func(size int, key []byte) (Hash, error)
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

func (a Algorithm) BlockSize() int {
	info := a.Info()
	return info.BlockSize
}

func (a Algorithm) OutputSize() Range {
	info := a.Info()
	return info.OutputSize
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

func (a Algorithm) NewKeyed(key []byte) (Hash, error) {
	info := a.Info()
	if info.NewKeyed == nil {
		err := fmt.Errorf("'%s' does not work as keyed hash", info.Name)
		panic(err)
	}

	if !info.Usage.CanFixedLengthHash() || !info.OutputSize.IsFixed() {
		err := fmt.Errorf("'%s' does not work as fixed-length hash", info.Name)
		panic(err)
	}

	size := info.OutputSize.Max
	return info.NewKeyed(size, key)
}

func (a Algorithm) NewKeyedWithSize(key []byte, size int) (Hash, error) {
	info := a.Info()
	if info.NewKeyed == nil {
		err := fmt.Errorf("'%s' does not work as keyed hash", info.Name)
		panic(err)
	}

	if info.Usage.CanVariableLengthHash() {
		if !info.OutputSize.Contains(size) {
			err := fmt.Errorf("'%s' does not support output size %d", info.Name, size)
			return nil, err
		}

		return info.NewKeyed(size, key)
	}

	// fixed-length keyed hash
	if !info.Usage.CanFixedLengthHash() {
		err := fmt.Errorf("'%s' does not work as fixed-length hash", info.Name)
		return nil, err
	}

	if !info.OutputSize.Contains(size) {
		err := fmt.Errorf("'%s' does not support output size %d", info.Name, size)
		return nil, err
	}

	return info.NewKeyed(size, key)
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

func (a Algorithm) KeyedSumWithSize(key []byte, size int, data []byte) ([]byte, error) {
	h, err := a.NewKeyedWithSize(key, size)
	if err != nil {
		return nil, err
	}

	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

func (a Algorithm) KeyedSum(key []byte, data []byte) ([]byte, error) {
	if !a.Info().Usage.CanFixedLengthHash() || !a.OutputSize().IsFixed() {
		err := fmt.Errorf("'%s' does not work as fixed-length hash", a.Info().Name)
		return nil, err
	}

	size := a.OutputSize().Max
	return a.KeyedSumWithSize(key, size, data)
}
