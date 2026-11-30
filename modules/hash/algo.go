package hash

import (
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
)

type Info struct {
	Name         string
	Usage        Usage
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
)

var algorithmInfo = map[Algorithm]Info{
	AlgorithmSHA1: {
		Name:  "SHA-1",
		Usage: UsageHash,
		New:   sha1.New,
	},
	AlgorithmSHA256: {
		Name:  "SHA-256",
		Usage: UsageHash,
		New:   sha256.New,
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
