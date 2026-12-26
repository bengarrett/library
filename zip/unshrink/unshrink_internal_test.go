package unshrink

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestCorruptStream(t *testing.T) {
	t.Parallel()

	t.Run("empty", func(t *testing.T) {
		t.Parallel()

		r := dcomp(bytes.NewReader(nil))
		defer r.Close()

		buf := make([]byte, 16)
		_, err := r.Read(buf)
		if !errors.Is(err, io.EOF) {
			t.Errorf("got %v, want %v", err, io.EOF)
		}
	})

	t.Run("excessive_bit_expansion", func(t *testing.T) {
		t.Parallel()

		// Repeatedly send control code 256 followed by 1 (bit expansion) until > 13 bits.
		var buf bytes.Buffer
		var bits uint32
		var bitCount uint
		writeCode := func(code uint16, width uint) {
			bits |= uint32(code) << bitCount
			bitCount += width
			for bitCount >= 8 {
				buf.WriteByte(byte(bits & 0xFF))
				bits >>= 8
				bitCount -= 8
			}
		}

		for width := uint(minBits); width <= maxBits; width++ {
			writeCode(control, width)
			writeCode(1, width)
		}
		if bitCount > 0 {
			buf.WriteByte(byte(bits))
		}

		r := dcomp(&buf)
		defer r.Close()

		out := make([]byte, 16)
		_, err := r.Read(out)
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("got %v, want %v", err, ErrCorrupt)
		}
	})
}
