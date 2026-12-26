package lzx

import (
	"errors"
	"io"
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

func TestTruncatedStreamReturnsUnexpectedEOF(t *testing.T) {
	t.Parallel()

	// Empty stream with a non-zero target length must not spin or underflow bits.
	d := newDecoder(nil)
	_, err := d.decode(1024)
	if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want io.ErrUnexpectedEOF or ErrCorrupt", err)
	}
	if d.br.bits < 0 {
		t.Fatalf("bitReader.bits went negative: %d", d.br.bits)
	}
}
