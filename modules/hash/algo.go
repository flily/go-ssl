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
	if !info.CanHash() {
		err := fmt.Errorf("'%s' does not work as hash", info.Name)
		panic(err)
	}

	return info
}

func (a Algorithm) CheckInfoXOF() *Info {
	info := a.Info()
	if !info.CanXOF() {
		err := fmt.Errorf("'%s' does not work as XOF", info.Name)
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

func (a Algorithm) checkHashInfo(info *Info, outputSize int, key []byte) (int, error) {
	var size int

	if outputSize < 0 {
		// output size not specified, only works for fixed-length hash
		if !info.OutputSize.IsFixed() {
			err := fmt.Errorf("'%s' does not work as fixed-length hash ", info.Name)
			return -1, err
		}

		size = info.OutputSize.Max

	} else {
		if !info.OutputSize.Contains(outputSize) {
			err := fmt.Errorf("'%s' does not support output size %d, expected %v", info.Name, outputSize, info.OutputSize)
			return -1, err
		}

		size = outputSize
	}

	if key == nil && info.Usage.IsKeyRequired() {
		err := fmt.Errorf("'%s' works only with a key", info.Name)
		return -1, err
	}

	if key != nil && !info.Usage.CanKeyed() {
		err := fmt.Errorf("'%s' does not work as keyed hash", info.Name)
		return -1, err
	}

	return size, nil
}

func (a Algorithm) newHash(outputSize int, key []byte) (Hash, error) {
	info := a.CheckInfoHash()
	size, err := a.checkHashInfo(info, outputSize, key)
	if err != nil {
		return nil, err
	}

	return info.NewHash(size, key)
}

func (a Algorithm) checkXOFInfo(info *Info, outputSize int, key []byte) (int, error) {
	if outputSize < 0 {
		err := fmt.Errorf("'%s' XOF requires an output size", info.Name)
		return -1, err
	}

	if !info.OutputSize.Contains(outputSize) {
		err := fmt.Errorf("'%s' does not support output size %d, expected %v", info.Name, outputSize, info.OutputSize)
		return -1, err
	}

	size := outputSize

	// keyed only XOF are not listed yet.
	// if key == nil && info.Usage.IsKeyRequired() {
	// 	err := fmt.Errorf("'%s' works only with a key", info.Name)
	// 	return -1, err
	// }

	if key != nil && !info.Usage.CanKeyed() {
		err := fmt.Errorf("'%s' does not work as keyed XOF", info.Name)
		return -1, err
	}

	return size, nil
}

func (a Algorithm) New() (Hash, error) {
	return a.newHash(-1, nil)
}

func (a Algorithm) NewWithSize(size int) (Hash, error) {
	return a.newHash(size, nil)
}

func (a Algorithm) newXOF(outputSize int, key []byte) (XOF, error) {
	info := a.CheckInfoXOF()
	size, err := a.checkXOFInfo(info, outputSize, key)
	if err != nil {
		return nil, err
	}

	return info.NewXOF(size, key)
}

func (a Algorithm) NewXOF(size int) (XOF, error) {
	return a.newXOF(size, nil)
}

func (a Algorithm) NewKeyed(key []byte) (Hash, error) {
	return a.newHash(-1, key)
}

func (a Algorithm) NewKeyedWithSize(key []byte, size int) (Hash, error) {
	return a.newHash(size, key)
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
	xof, err := a.NewXOF(length)
	if err != nil {
		panic(err)
	}

	_, _ = xof.Write(data)
	result := make([]byte, length)
	_, _ = xof.Read(result)
	return result
}

func (a Algorithm) KeyedSumXOF(key []byte, length int, data []byte) []byte {
	xof, err := a.newXOF(length, key)
	if err != nil {
		panic(err)
	}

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

func (a Algorithm) NewHashWith(opts ...*HashOption) (Hash, error) {
	opt := JoinOptions(opts...)

	return a.newHash(opt.OutputSize, opt.Key)
}

func (a Algorithm) NewXOFWith(opts ...*HashOption) (XOF, error) {
	opt := JoinOptions(opts...)

	return a.newXOF(opt.OutputSize, opt.Key)
}
