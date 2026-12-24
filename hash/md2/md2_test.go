package md2

import (
	"testing"

	"crypto/rand"

	opt "github.com/flily/go-ssl/hash/md2/opt"     //nolint:staticcheck
	rfc "github.com/flily/go-ssl/hash/md2/rfc1319" //nolint:staticcheck
)

func BenchmarkMD2(b *testing.B) {
	data := make([]byte, 1024*1024*10)
	_, _ = rand.Read(data)

	b.Run("rfc1319", func(bb *testing.B) {
		bb.ReportAllocs()

		for bb.Loop() {
			_ = rfc.Sum(data)
		}
	})
	b.Run("optimized", func(bb *testing.B) {
		bb.ReportAllocs()

		for bb.Loop() {
			_ = opt.Sum(data)
		}
	})
}
