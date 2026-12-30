package des

import (
	"bytes"
	"testing"

	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"encoding/hex"
)

func TestDESEncrypt(t *testing.T) {
	key := []byte{
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	}

	data := []byte{
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	}

	stdDes, err := des.NewCipher(key)
	if err != nil {
		t.Fatalf("Failed to create DES cipher: %v", err)
	}

	exp := make([]byte, 8)
	stdDes.Encrypt(exp, data)

	my := NewDES(key)
	got := make([]byte, 8)
	my.Encrypt(got, data)

	if !bytes.Equal(exp, got) {
		t.Errorf("Expected %v, got %v", hex.EncodeToString(exp), hex.EncodeToString(got))
	}
}

func TestDESSubkeysInterface(t *testing.T) {
	_ = func() cipher.Block {
		return &DESKeys{}
	}()
}

func TestDESEncryptRandom(t *testing.T) {
	buf := make([]byte, 16)
	exp := make([]byte, 8)
	got := make([]byte, 8)

	for range 100 {
		_, _ = rand.Read(buf)
		key, data := buf[:8], buf[8:]
		stdDes, _ := des.NewCipher(key)
		stdDes.Encrypt(exp, data)

		my := NewDES(key)
		my.Encrypt(got, data)

		if !bytes.Equal(exp, got) {
			t.Errorf("Random test: Expected %v, got %v", hex.EncodeToString(exp), hex.EncodeToString(got))
		}
	}
}

func TestDESDecrypt(t *testing.T) {
	key := []byte{
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	}

	data := []byte{
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	}
	cipher := make([]byte, 8)
	plain := make([]byte, 8)

	my := NewDES(key)
	my.Encrypt(cipher, data)

	my.Decrypt(plain, cipher)

	if !bytes.Equal(plain, data) {
		t.Errorf("Expected %v, got %v", hex.EncodeToString(plain), hex.EncodeToString(data))
	}
}

func TestDESDecryptRandom(t *testing.T) {
	buf := make([]byte, 16)
	cipher := make([]byte, 8)
	plain := make([]byte, 8)

	for range 100 {
		_, _ = rand.Read(buf)
		key, data := buf[:8], buf[8:]

		my := NewDES(key)
		my.Encrypt(cipher, data)
		my.Decrypt(plain, cipher)

		if !bytes.Equal(plain, data) {
			t.Errorf("Expected %v, got %v", hex.EncodeToString(plain), hex.EncodeToString(data))
		}
	}
}

func BenchmarkDESNewAndEncrypt(b *testing.B) {
	key := []byte{
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	}
	size := 1_000_000
	dataList := make([][]byte, 0, size)
	for range size {
		data := make([]byte, 8)
		rand.Read(data)
		dataList = append(dataList, data)
	}

	b.Run("std", func(bb *testing.B) {
		out := make([]byte, 8)
		for i := range bb.N {
			stdDes, _ := des.NewCipher(key)
			stdDes.Encrypt(out, dataList[i%size])
		}
	})
	b.Run("my", func(bb *testing.B) {
		out := make([]byte, 8)
		for i := range bb.N {
			my := NewDES(key)
			my.Encrypt(out, dataList[i%size])
		}
	})
}

func BenchmarkDESEncrypt(b *testing.B) {
	key := []byte{
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	}
	size := 1_000_000
	dataList := make([][]byte, 0, size)
	for range size {
		data := make([]byte, 8)
		rand.Read(data)
		dataList = append(dataList, data)
	}

	stdDes, _ := des.NewCipher(key)
	my := NewDES(key)

	b.Run("std", func(bb *testing.B) {
		out := make([]byte, 8)
		for i := range bb.N {
			stdDes.Encrypt(out, dataList[i%size])
		}
	})
	b.Run("my", func(bb *testing.B) {
		out := make([]byte, 8)
		for i := range bb.N {
			my.Encrypt(out, dataList[i%size])
		}
	})
}
