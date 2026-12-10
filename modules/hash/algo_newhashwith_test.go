package hash

import (
	"testing"

	"strings"
)

func TestAlgorithmNewHashWithDefaultOnFixedUnkeyedHashSHA256(t *testing.T) {
	opt := DefaultHashOption()

	_, err := SHA256.NewHashWith(opt)
	if err != nil {
		t.Fatalf("failed to create new hash with default option: %v", err)
	}
}

func TestAlgorithmNewHashWithValidSizeOnFixedUnkeyedHashSHA256(t *testing.T) {
	opt := WithSize(32)

	_, err := SHA256.NewHashWith(opt)
	if err != nil {
		t.Fatalf("failed to create new hash with valid size option: %v", err)
	}
}

func TestAlgorithmNewHashWithInvalidSizeOnFixedUnkeyedHashSHA256(t *testing.T) {
	opt := WithSize(100)

	_, err := SHA256.NewHashWith(opt)
	if err == nil {
		t.Fatalf("expected error when creating new hash with invalid size option")
	}

	message := "does not support output size 100, expected 32"
	if !strings.Contains(err.Error(), message) {
		t.Fatalf("expected error message to contain %q, but got %q", message, err.Error())
	}
}
