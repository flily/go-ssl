package hash

import (
	"fmt"
)

type Algorithm int

func (a Algorithm) Info() *Info {
	info, ok := algorithmInfo[a]
	if !ok {
		err := fmt.Errorf("unsupported algorithm '%d'", a)
		panic(err)
	}

	return &info
}

func (a Algorithm) CheckInfoHash() *Info {
	info := a.Info()
	if info.NewHash == nil {
		err := fmt.Errorf("'%s' does not implement as hash", info.Name)
		panic(err)
	}

	return info
}

func (a Algorithm) CheckInfoXOF() *Info {
	info := a.Info()
	if info.NewXOF == nil {
		err := fmt.Errorf("'%s' does not implement as XOF", info.Name)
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

func (a Algorithm) newHash(info *Info, size int) (Hash, error) {
	if !info.Usage.CanHash() {
		err := fmt.Errorf("'%s' does not work as standard hash", info.Name)
		return nil, err
	}

	if !info.OutputSize.Contains(size) {
		err := fmt.Errorf("'%s' does not support output size %d", info.Name, size)
		return nil, err
	}

	return info.NewHash(size, nil)
}

func (a Algorithm) New() (Hash, error) {
	info := a.CheckInfoHash()

	if !info.OutputSize.IsFixed() {
		err := fmt.Errorf("'%s' does not work as fixed-length hash", info.Name)
		return nil, err
	}

	return a.newHash(info, info.OutputSize.Max)
}

func (a Algorithm) NewWithSize(size int) (Hash, error) {
	info := a.CheckInfoHash()

	return a.newHash(info, size)
}

func (a Algorithm) NewXOF(size int) XOF {
	info := a.CheckInfoXOF()

	if !info.Usage.CanXOF() {
		err := fmt.Errorf("'%s' does not work as XOF", info.Name)
		panic(err)
	}

	if !info.OutputSize.Contains(size) {
		err := fmt.Errorf("'%s' does not support output size %d", info.Name, size)
		panic(err)
	}

	xof, err := info.NewXOF(size, nil)
	if err != nil {
		panic(err)
	}

	return xof
}

func (a Algorithm) newKeyed(info *Info, size int, key []byte) (Hash, error) {
	if !info.Usage.CanKeyedHash() {
		err := fmt.Errorf("'%s' does not work as keyed hash", info.Name)
		return nil, err
	}

	if !info.OutputSize.Contains(size) {
		err := fmt.Errorf("'%s' does not support output size %d", info.Name, size)
		return nil, err
	}

	return info.NewHash(size, key)
}

func (a Algorithm) NewKeyed(key []byte) (Hash, error) {
	info := a.CheckInfoHash()

	if !info.OutputSize.IsFixed() {
		err := fmt.Errorf("'%s' does not work as fixed-length keyed hash", info.Name)
		return nil, err
	}

	size := info.OutputSize.Max
	return a.newKeyed(info, size, key)
}

func (a Algorithm) NewKeyedWithSize(key []byte, size int) (Hash, error) {
	info := a.CheckInfoHash()

	return a.newKeyed(info, size, key)
}

func (a Algorithm) Sum(data []byte) []byte {
	h, err := a.New()
	if err != nil {
		panic(err)
	}

	_, _ = h.Write(data)
	return h.Sum(nil)
}

func (a Algorithm) SumWithSize(size int, data []byte) ([]byte, error) {
	h, err := a.NewWithSize(size)
	if err != nil {
		return nil, err
	}

	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

func (a Algorithm) SumXOF(length int, data []byte) []byte {
	xof := a.NewXOF(length)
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
	h, err := a.NewKeyed(key)
	if err != nil {
		return nil, err
	}

	_, _ = h.Write(data)
	return h.Sum(nil), nil
}
