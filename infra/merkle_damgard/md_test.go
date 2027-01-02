package merkle_damgard

import (
	"testing"

	"crypto/rand"
	"hash"
	"slices"

	md4Consts "github.com/flily/go-ssl/hash/md4/consts"
	md4 "github.com/flily/go-ssl/hash/md4/rfc1320" //nolint:staticcheck
	md5Consts "github.com/flily/go-ssl/hash/md5/consts"
	md5 "github.com/flily/go-ssl/hash/md5/rfc1321"
	ripemdConsts "github.com/flily/go-ssl/hash/ripemd/consts"
	ripemd160 "github.com/flily/go-ssl/hash/ripemd/spec/ripemd160"
)

func testMerkleDamgardOn(t *testing.T, std hash.Hash, md hash.Hash) {
	t.Helper()

	testData := make([][]byte, 0, 10)

	testData = append(testData,
		[]byte(""),
		[]byte("a"),
		[]byte("abc"),
		[]byte("message digest"),
		[]byte("abcdefghijklmnopqrstuvwxyz"),
		[]byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
		[]byte("12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
		[]byte("the quick brown fox jumps over the lazy dog"),
	)

	veryLong := make([]byte, 1_000_000)
	_, _ = rand.Read(veryLong)
	testData = append(testData, veryLong)

	for i, data := range testData {
		std.Reset()
		std.Write(data)
		exp := std.Sum(nil)

		md.Reset()
		md.Write(data)
		got := md.Sum(nil)

		if !slices.Equal(exp, got) {
			t.Errorf("MerkleDamgard mismatch on case %d: expected %x, got %x", i, exp, got)
		}
	}
}

func TestMerkleDamgardOnMD4(t *testing.T) {
	std := md4.New()
	md4State := NewMerkleDamgardContext(md4.BlockSize, md4Consts.InitialState[:], md4.MD4Transform)

	testMerkleDamgardOn(t, std, md4State)
}

func TestMerkleDamgardOnMD5(t *testing.T) {
	std := md5.NewContext()
	md5State := NewMerkleDamgardContext(md5.BlockSize, md5Consts.InitialState[:], md5.MD5Transform)

	testMerkleDamgardOn(t, std, md5State)
}

func TestMerkleDamgardOnRipemd160(t *testing.T) {
	std := ripemd160.NewContext()
	ripemd160State := NewMerkleDamgardContext(ripemd160.BlockSize, ripemdConsts.Ripemd160InitialState[:], ripemd160.Transform)

	testMerkleDamgardOn(t, std, ripemd160State)
}
