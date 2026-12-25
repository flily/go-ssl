package md5

import (
	"testing"

	"crypto/rand"
	"encoding/hex"
)

func TestMD5BasicInfo(t *testing.T) {
	s := NewMD5Context()
	if s.Size() != MD5OutputSize {
		t.Errorf("MD5 size = %d; want %d", s.Size(), MD5OutputSize)
	}
	if s.BlockSize() != MD5BlockSize {
		t.Errorf("MD5 block size = %d; want %d", s.BlockSize(), MD5BlockSize)
	}
}

func TestMD5(t *testing.T) {
	testSuite := []struct {
		input    string
		expected string
	}{
		{"", "d41d8cd98f00b204e9800998ecf8427e"},
		{"a", "0cc175b9c0f1b6a831c399e269772661"},
		{"abc", "900150983cd24fb0d6963f7d28e17f72"},
		{"message digest", "f96b697d7cb7938d525a2f31aaf161d0"},
		{"abcdefghijklmnopqrstuvwxyz",
			"c3fcd3d76192e4007dfb496cca67e13b"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
			"d174ab98d277d9f5a5611c2c9f419d9f"},
		{"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
			"57edf4a22be3c955ac49da2e2107b67a"},
	}

	for _, tt := range testSuite {
		digest := Sum([]byte(tt.input))
		got := hex.EncodeToString(digest[:])
		if got != tt.expected {
			t.Errorf("MD5(%q) = %s; want %s", tt.input, got, tt.expected)
		}
	}
}

func BenchmarkMD5Small(b *testing.B) {
	b.ReportAllocs()

	data := []byte("the quick brown fox jumps over the lazy dog")
	for b.Loop() {
		_ = Sum(data)
	}
}

func BenchmarkMD5Large(b *testing.B) {
	b.ReportAllocs()

	data := make([]byte, 1024*1024*10) // 10 MiB of data
	_, _ = rand.Read(data)

	for b.Loop() {
		_ = Sum(data)
	}
}
