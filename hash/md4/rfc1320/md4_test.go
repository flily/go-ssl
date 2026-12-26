package md4

import (
	"testing"

	"crypto/rand"
	"fmt"
)

func TestMD4BasicInfo(t *testing.T) {
	s := NewMD4Context()
	if s.Size() != MD4OutputSize {
		t.Errorf("MD4 size = %d; want %d", s.Size(), MD4OutputSize)
	}
	if s.BlockSize() != MD4BlockSize {
		t.Errorf("MD4 block size = %d; want %d", s.BlockSize(), MD4BlockSize)
	}
}

func TestMD4(t *testing.T) {
	testSuite := []struct {
		input    string
		expected string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
		{"abcdefghijklmnopqrstuvwxyz",
			"d79e1c308aa5bbcdeea8ed63df412da9"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
			"043f8582f241db351ce627e153e7f0e4"},
		{"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
			"e33b4ddc9c38f2199c3e7b164fcc0536"},
	}

	for _, tt := range testSuite {
		s := NewMD4Context()
		s.Update([]byte(tt.input))
		digest := s.Final()
		got := fmt.Sprintf("%x", digest)
		if got != tt.expected {
			t.Errorf("MD4(%q) = %s; want %s", tt.input, got, tt.expected)
		}
	}
}

func BenchmarkMD4Small(b *testing.B) {
	b.ReportAllocs()

	data := []byte("the quick brown fox jumps over the lazy dog")
	for b.Loop() {
		_ = Sum(data)
	}
}

func BenchmarkMD4Large(b *testing.B) {
	b.ReportAllocs()

	data := make([]byte, 1024*1024*10) // 10 MiB of data
	_, _ = rand.Read(data)

	for b.Loop() {
		_ = Sum(data)
	}
}
