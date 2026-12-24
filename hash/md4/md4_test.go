package md4

import (
	"testing"

	"crypto/rand"

	std "golang.org/x/crypto/md4" //nolint:staticcheck

	opt1 "github.com/flily/go-ssl/hash/md4/opt1"   //nolint:staticcheck
	rfc "github.com/flily/go-ssl/hash/md4/rfc1320" //nolint:staticcheck
)

func BenchmarkMD4Large(b *testing.B) {
	b.ReportAllocs()

	data := make([]byte, 1024*1024*10) // 10 MiB of data
	_, _ = rand.Read(data)

	b.Run("optimized", func(bb *testing.B) {
		bb.ReportAllocs()

		for bb.Loop() {
			_ = opt1.Sum(data)
		}
	})

	b.Run("rfc1320", func(bb *testing.B) {
		bb.ReportAllocs()

		for bb.Loop() {
			_ = rfc.Sum(data)
		}
	})

	b.Run("stdlib", func(bb *testing.B) {
		bb.ReportAllocs()

		for bb.Loop() {
			md4 := std.New()
			_, _ = md4.Write(data)
			_ = md4.Sum(nil)
		}
	})
}
