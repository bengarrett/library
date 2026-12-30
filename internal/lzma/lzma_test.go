package lzma_test

import (
	"errors"
	"testing"

	"github.com/bengarrett/library/internal/lzma"
)

func TestErrors(t *testing.T) {
	_, err := lzma.DecodeUPX([]byte{0x1A}, 16)
	if !errors.Is(err, lzma.ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}

	_, err = lzma.DecodeUPX([]byte{0xFF, 0x03, 0, 0, 0, 0, 0}, 16)
	if !errors.Is(err, lzma.ErrFormat) {
		t.Fatalf("expected ErrFormat for invalid UPX props, got %v", err)
	}

	var opts lzma.Options
	_, err = lzma.Decode([]byte{0, 0, 0, 0, 0}, -1, opts)
	if !errors.Is(err, lzma.ErrFormat) {
		t.Fatalf("expected ErrFormat for negative size, got %v", err)
	}

	out, err := lzma.Decode(nil, 0, opts)
	if err != nil || len(out) != 0 {
		t.Fatalf("expected empty output with nil error, got len=%d err=%v", len(out), err)
	}
}
