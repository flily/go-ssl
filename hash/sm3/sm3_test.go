package sm3

import (
	"testing"

	"crypto/rand"

	opt "github.com/flily/go-ssl/hash/sm3/opt"
	ref "github.com/flily/go-ssl/hash/sm3/spec"
)

func BenchmarkSM3Long(b *testing.B) {
	b.ReportAllocs()

	msg := make([]byte, 1024*1024*100)
	_, _ = rand.Read(msg)

	b.Run("ref", func(bb *testing.B) {
		for bb.Loop() {
			_ = ref.Sum(msg)
		}
	})
	b.Run("optimized", func(bb *testing.B) {
		for bb.Loop() {
			_ = opt.Sum(msg)
		}
	})
}
