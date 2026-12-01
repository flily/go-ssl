package hash

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"fmt"
)

type Info struct {
	Name         string
	Usage        Usage
	BlockSize    int
	OutputSize   Range
	New          func() XHash
	NewXOF       func() XXOF
	NewVariable  func(length int) (XHash, error)
	NewKeyedHash func(key []byte) (XHash, error)
}

type Algorithm int

const (
	AlgorithmInvalid Algorithm = iota
	AlgorithmSHA1
	AlgorithmSHA256
	AlgorithmSHAKE128
)

var algorithmInfo = map[Algorithm]Info{
	AlgorithmSHA1: {
		Name:       "SHA-1",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(20),
		New:        sha1.New,
	},
	AlgorithmSHA256: {
		Name:       "SHA-256",
		Usage:      UsageHash,
		BlockSize:  64,
		OutputSize: NewFixedRange(32),
		New:        sha256.New,
	},
	AlgorithmSHAKE128: {
		Name:       "SHAKE-128",
		Usage:      UsageXOF,
		BlockSize:  168,
		OutputSize: NewUnlimitedRange(),
		NewXOF:     xofWrap(sha3.NewSHAKE128),
	},
}

func (a Algorithm) Info() Info {
	info, ok := algorithmInfo[a]
	if !ok {
		err := fmt.Errorf("unsupported algorithm '%d'", a)
		panic(err)
	}
	return info
}

func (a Algorithm) New() XHash {
	info := a.Info()
	if info.New == nil {
		err := fmt.Errorf("'%s' does not work as fixed-length hash", info.Name)
		panic(err)
	}

	return info.New()
}

func (a Algorithm) NewXOF() XXOF {
	info := a.Info()
	if info.NewXOF == nil {
		err := fmt.Errorf("'%s' does not work as XOF", info.Name)
		panic(err)
	}

	return info.NewXOF()
}

func (a Algorithm) NewVariable(length int) (XHash, error) {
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

func (a Algorithm) NewKeyedHash(key []byte) (XHash, error) {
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
