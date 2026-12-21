package sm3

import (
	opt "github.com/flily/go-ssl/hash/sm3/opt"
)

func New() *opt.SM3State {
	return opt.NewSM3State()
}
