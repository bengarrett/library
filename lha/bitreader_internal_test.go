package lha

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestTruncatedStreamReturnsUnexpectedEOF(t *testing.T) {
	t.Parallel()

	// lh1 with an empty stream and large declared size must stop promptly.
	_, err := decodeLH1(bytes.NewReader(nil), 1<<20)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("lh1: got %v, want io.ErrUnexpectedEOF", err)
	}

	// static (lh5) with a non-zero block size and truncated payload must stop promptly.
	_, err = static(bytes.NewReader([]byte{0x00, 0x64}), 1<<20, lh5Bits)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("static: got %v, want io.ErrUnexpectedEOF", err)
	}
}
