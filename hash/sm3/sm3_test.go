package sm3

import (
	"testing"

	"bytes"
	"crypto/rand"

	opt1 "github.com/flily/go-ssl/hash/sm3/opt1"
	opt2 "github.com/flily/go-ssl/hash/sm3/opt2"
	ref "github.com/flily/go-ssl/hash/sm3/spec"
	"github.com/flily/go-ssl/hash/sm3/testvectors"
)

func TestSM3OnTestVector1(t *testing.T) {
	msg := testvectors.TestVector1Message

	t.Run("ref", func(tt *testing.T) {
		got := ref.Sum(msg)
		want := testvectors.TestVector1DigestResult
		if !bytes.Equal(got, want) {
			tt.Errorf("ref: got %x, want %x", got, want)
		}
	})
	t.Run("opt1", func(tt *testing.T) {
		got := opt1.Sum(msg)
		want := testvectors.TestVector1DigestResult
		if !bytes.Equal(got, want) {
			tt.Errorf("opt1: got %x, want %x", got, want)
		}
	})
	t.Run("opt2", func(tt *testing.T) {
		got := opt2.Sum(msg)
		want := testvectors.TestVector1DigestResult
		if !bytes.Equal(got, want) {
			tt.Errorf("opt2: got %x, want %x", got, want)
		}
	})

}

func BenchmarkSM3Long(b *testing.B) {
	b.ReportAllocs()

	msg := make([]byte, 1024*1024*10)
	_, _ = rand.Read(msg)

	b.Run("ref", func(bb *testing.B) {
		for bb.Loop() {
			_ = ref.Sum(msg)
		}
	})
	b.Run("optimized 1", func(bb *testing.B) {
		for bb.Loop() {
			_ = opt1.Sum(msg)
		}
	})
	b.Run("optimized 2", func(bb *testing.B) {
		for bb.Loop() {
			_ = opt2.Sum(msg)
		}
	})
}
