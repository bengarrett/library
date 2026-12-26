package dcl_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/bengarrett/library/dcl"
	"github.com/nalgeon/be"
)

func TestDecompress(t *testing.T) {
	t.Parallel()

	// Reference vector from Mark Adler's blast.c:
	// binary literals, 1 KiB dictionary -> "AIAIAIAIAIAIA"
	stream := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	got, err := dcl.Decompress(stream)
	be.Err(t, err, nil)
	be.Equal(t, string(got), "AIAIAIAIAIAIA")
}

func TestChunkedRead(t *testing.T) {
	t.Parallel()

	stream := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	r, err := dcl.NewReader(bytes.NewReader(stream))
	be.Err(t, err, nil)

	var out []byte
	buf := make([]byte, 3)
	for {
		n, err := r.Read(buf)
		out = append(out, buf[:n]...)
		if errors.Is(err, io.EOF) {
			break
		}
		be.Err(t, err, nil)
	}
	be.Equal(t, string(out), "AIAIAIAIAIAIA")
}

func TestErrors(t *testing.T) {
	t.Parallel()

	t.Run("truncated header", func(t *testing.T) {
		t.Parallel()
		_, err := dcl.NewReader(bytes.NewReader([]byte{0x00}))
		be.True(t, err != nil)
	})

	t.Run("invalid literal flag", func(t *testing.T) {
		t.Parallel()
		_, err := dcl.NewReader(bytes.NewReader([]byte{0x02, 0x04}))
		be.Err(t, err, dcl.ErrFormat)
	})

	t.Run("invalid dict bits", func(t *testing.T) {
		t.Parallel()
		_, err := dcl.NewReader(bytes.NewReader([]byte{0x00, 0x07}))
		be.Err(t, err, dcl.ErrFormat)
	})

	t.Run("truncated stream", func(t *testing.T) {
		t.Parallel()
		_, err := dcl.Decompress([]byte{0x00, 0x04, 0x82, 0x24})
		be.Err(t, err, dcl.ErrCorrupt)
	})
}
