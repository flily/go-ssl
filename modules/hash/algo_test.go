package hash

import (
	"testing"

	"strings"
)

func shouldPanic(t *testing.T, message string) {
	t.Helper()

	r := recover()
	if r == nil {
		t.Fatalf("expect panic")
	}

	err, ok := r.(error)
	if !ok {
		t.Fatalf("expect panic with error, got %v", r)
	}

	if !strings.Contains(err.Error(), message) {
		t.Errorf("expect panic message '%s'", message)
		t.Fatalf("                got: '%s'", err.Error())
	}
}

func TestAlgorithmInfoInvalid(t *testing.T) {
	defer shouldPanic(t, "unsupported algorithm")

	_ = Invalid.Info()

	t.Fatalf("codes above should panic and not reach here")
}
