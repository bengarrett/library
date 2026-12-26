package lzx

import (
	"errors"
	"testing"
)

func TestTableOversubscribed(t *testing.T) {
	t.Parallel()

	// Three symbols of length 1 exceed the Kraft sum (3/2 > 1).
	_, err := table([]byte{1, 1, 1}, preTableBits)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrCorrupt", err)
	}

	// Oversubscribed fallback tree (lengths > tableBits).
	lens := make([]byte, 40)
	lens[0] = 1
	lens[1] = 1
	lens[2] = 7
	lens[3] = 8
	_, err = table(lens, preTableBits)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrCorrupt", err)
	}
}
