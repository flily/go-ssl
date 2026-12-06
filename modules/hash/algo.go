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

	if info.Usage.IsKeyRequired() {
		err := fmt.Errorf("%s works only with a key", info.Name)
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
	if !info.Usage.CanKeyed() {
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

// Sum computes the hash of the given data using the default output size.
// It panics if the hash algorithm does not support standard fixed-length hashing.
func (a Algorithm) Sum(data []byte) []byte {
	h, err := a.New()
	if err != nil {
		panic(err)
	}

	_, _ = h.Write(data)
	return h.Sum(nil)
}

// SumInSize computes the hash of the given data using the specified output size.
// It returns error if the hash algorithm does not support the given output size.
func (a Algorithm) SumInSize(size int, data []byte) ([]byte, error) {
	h, err := a.NewWithSize(size)
	if err != nil {
		return nil, err
	}

	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// SumXOF computes the XOF of the given data with the specified output length.
// It panics if the hash algorithm does not support XOF.
func (a Algorithm) SumXOF(length int, data []byte) []byte {
	xof := a.NewXOF(length)
	_, _ = xof.Write(data)

	result := make([]byte, length)
	_, _ = xof.Read(result)
	return result
}

// KeyedSumInSize computes the keyed hash of the given data using the specified output size.
// It returns error if the hash algorithm does not support the given output size.
func (a Algorithm) KeyedSumInSize(key []byte, size int, data []byte) ([]byte, error) {
	h, err := a.NewKeyedWithSize(key, size)
	if err != nil {
		return nil, err
	}

	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// KeyedSum computes the keyed hash of the given data using the default output size.
// It returns error if the hash algorithm does not support keyed hashing.
func (a Algorithm) KeyedSum(key []byte, data []byte) ([]byte, error) {
	h, err := a.NewKeyed(key)
	if err != nil {
		return nil, err
	}

	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

func (a Algorithm) newCheckInfo(info *Info, opt *HashOption) error {
	if !info.OutputSize.Contains(opt.OutputSize) {
		err := fmt.Errorf("'%s' does not support output size %d", info.Name, opt.OutputSize)
		return err
	}

	if opt.Key == nil {
		if info.Usage.IsKeyRequired() {
			err := fmt.Errorf("'%s' requires a key", info.Name)
			return err
		}
	} else {
		if !info.Usage.CanKeyed() {
			err := fmt.Errorf("'%s' does not support keyed hashing", info.Name)
			return err
		}
	}

	return nil
}

func (a Algorithm) NewHashWith(opts ...*HashOption) (Hash, error) {
	opt := JoinOptions(opts...)

	info := a.CheckInfoHash()
	if !info.Usage.CanHash() {
		err := fmt.Errorf("'%s' does not support NewHash", info.Name)
		return nil, err
	}

	if err := a.newCheckInfo(info, opt); err != nil {
		return nil, err
	}

	return info.NewHash(opt.OutputSize, opt.Key)
}

func (a Algorithm) NewXOFWith(opts ...*HashOption) (XOF, error) {
	opt := JoinOptions(opts...)

	info := a.CheckInfoXOF()

	if !info.Usage.CanXOF() {
		err := fmt.Errorf("'%s' does not work as XOF", info.Name)
		return nil, err
	}

	if err := a.newCheckInfo(info, opt); err != nil {
		return nil, err
	}

	return info.NewXOF(opt.OutputSize, opt.Key)
}
