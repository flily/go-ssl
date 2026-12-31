package md5

import (
	"crypto/rand"
	"testing"

	std "crypto/md5"

	opt "github.com/flily/go-ssl/hash/md5/opt"
	rfc1321 "github.com/flily/go-ssl/hash/md5/rfc1321"
)

func BenchmarkMD5Large(b *testing.B) {
	b.ReportAllocs()

	data := make([]byte, 1024*1024*10) // 10 MiB of data
	_, _ = rand.Read(data)

	b.Run("rfc1321", func(bb *testing.B) {
		bb.ReportAllocs()

		for bb.Loop() {
			_ = rfc1321.Sum(data)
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

	b.Run("optimized", func(bb *testing.B) {
		bb.ReportAllocs()

		for bb.Loop() {
			_ = opt.Sum(data)
		}
	})
}
