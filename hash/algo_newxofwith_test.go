package hash

import (
	"testing"

	"strings"
)

func TestAlgorithmNewXOFWithDefaultOnUnkeyedXOFSHAKE128(t *testing.T) {
	opt := DefaultHashOption()

	message := "XOF requires an output size"
	_, err := SHAKE128.NewXOFWith(opt)
	if err == nil {
		t.Fatalf("expected error when creating new XOF with default option: %v", message)
	}

	if !strings.Contains(err.Error(), message) {
		t.Fatalf("expected error message to contain %q, but got %q", message, err.Error())
	}
}

func TestAlgorithmNewXOFWithValidSizeOnUnkeyedXOFSHAKE128(t *testing.T) {
	opt := WithSize(32)

	_, err := SHAKE128.NewXOFWith(opt)
	if err != nil {
		t.Fatalf("failed to create new XOF with valid size option: %v", err)
	}
}
