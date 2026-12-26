package arj

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestTruncatedStreamReturnsUnexpectedEOF(t *testing.T) {
	t.Parallel()

	// Fastest mode with an empty stream and large declared size must stop promptly.
	_, err := fastest(bytes.NewReader(nil), 1<<20)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("fastest: got %v, want io.ErrUnexpectedEOF", err)
	}

	// Block decoder with a non-zero block size and truncated payload must stop promptly.
	// Block size = 100 (0x0064), preTree n = 0 (constant symbol 0), symbol n = 0 (constant literal 'A').
	_, err = decode(bytes.NewReader([]byte{0x00, 0x64}), 1<<20)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("decode: got %v, want io.ErrUnexpectedEOF", err)
	}
}
