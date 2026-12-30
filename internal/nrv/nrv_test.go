package nrv_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/bengarrett/library/internal/nrv"
)

// bitWriter encodes NRV control bits into fixed-width little-endian words,
// interleaved with raw literal/distance bytes just like UCL/NRV streams.
type bitWriter struct {
	width   int
	data    []byte
	wordPos int
	bits    uint32
	used    int
}

func newBitWriter(width int) *bitWriter {
	return &bitWriter{
		width:   width,
		data:    nil,
		wordPos: -1,
		bits:    0,
		used:    width,
	}
}

func (w *bitWriter) bit(value uint32) {
	if w.used == w.width {
		w.commit()
		w.wordPos = len(w.data)
		w.data = append(w.data, make([]byte, w.width/nrv.Bits8)...)
		w.bits = 0
		w.used = 0
	}
	w.bits = (w.bits << 1) | (value & 1)
	w.used++
}

func (w *bitWriter) rawByte(value byte) {
	w.data = append(w.data, value)
}

func (w *bitWriter) commit() {
	if w.wordPos < 0 {
		return
	}
	remaining := w.width - w.used
	padded := w.bits << remaining
	switch w.width {
	case nrv.Bits8:
		w.data[w.wordPos] = byte(padded & math.MaxUint8)
	case nrv.Bits16:
		binary.LittleEndian.PutUint16(w.data[w.wordPos:w.wordPos+2], uint16(padded&math.MaxUint16))
	case nrv.Bits32:
		binary.LittleEndian.PutUint32(w.data[w.wordPos:w.wordPos+4], padded)
	}
}

func (w *bitWriter) flush() []byte {
	w.commit()
	return w.data
}

// writeEnd appends the NRV end-of-stream marker (encoded distance 0xFFFFFFFF).
func (w *bitWriter) writeEnd(variant nrv.Variant) {
	w.bit(0) // match
	if variant == nrv.VariantB {
		// Standard varint for 0x01000002 (minus bias 3 -> 0xFFFFFF).
		writeVarInt(w, 0x01000002)
	} else {
		writeSkewedVarInt(w, 0x01000002)
	}
	w.rawByte(0xFF)
}

func writeVarInt(w *bitWriter, value uint32) {
	// Collect bits below the leading 1.
	var bits []uint32
	for v := value; v > 1; v >>= 1 {
		bits = append(bits, v&1)
	}
	for i, bit := range slices.Backward(bits) {
		w.bit(bit)
		if i == 0 {
			w.bit(1)
		} else {
			w.bit(0)
		}
	}
}

func writeSkewedVarInt(w *bitWriter, value uint32) {
	// Inverse of readSkewedVarInt: the final step computes value = v*2 + high,
	// and each earlier step computes v = ((prev*2 + high) - 1)*2 + extra.
	type step struct {
		high  uint32
		extra uint32
	}
	var steps []step
	cur := value
	lastHigh := cur & 1
	cur >>= 1
	for cur > 1 {
		extra := cur & 1
		mid := (cur >> 1) + 1
		steps = append(steps, step{high: mid & 1, extra: extra})
		cur = mid >> 1
	}
	for _, entry := range slices.Backward(steps) {
		w.bit(entry.high)
		w.bit(0)
		w.bit(entry.extra)
	}
	w.bit(lastHigh)
	w.bit(1)
}

func encodeLiteralsAndEnd(variant nrv.Variant, width int, text []byte) []byte {
	w := newBitWriter(width)
	for _, b := range text {
		w.bit(1)
		w.rawByte(b)
	}
	w.writeEnd(variant)
	return w.flush()
}

// encodeLiteralThenMatch encodes literals followed by a single back-reference
// of distance 4 and length 4, then end-of-stream.
func encodeLiteralThenMatch(variant nrv.Variant, width int) ([]byte, []byte) {
	prefix := []byte("ABCD")
	want := []byte("ABCDABCD")
	w := newBitWriter(width)
	for _, b := range prefix {
		w.bit(1)
		w.rawByte(b)
	}
	w.bit(0) // match
	if variant == nrv.VariantB {
		// Code 3 => (3-3)<<8 | 3 = 3 => distance 4.
		writeVarInt(w, 3)
		w.rawByte(3)
		// Length 4 => stored as 3 (bits 1,1).
		w.bit(1)
		w.bit(1)
		w.writeEnd(variant)
		return w.flush(), want
	}
	// Combined = (4-1)<<1 = 6; inverted low bit (carry) = 1.
	// Code 3 => (3-3)<<8 | 6 = 6 => distance 4, carry 1.
	writeSkewedVarInt(w, 3)
	w.rawByte(6)
	if variant == nrv.VariantD {
		// length = carry*2 + low = 1*2 + 1 = 3 => copy 4 bytes.
		w.bit(1)
	} else {
		// VariantE with carry=1: length = 1 + bit; bit=1 => 2 => copy 3 bytes.
		w.bit(1)
		want = []byte("ABCDABC")
	}
	w.writeEnd(variant)
	return w.flush(), want
}

func TestDecodeAllVariantsAndWidths(t *testing.T) {
	variants := []struct {
		name    string
		variant nrv.Variant
	}{
		{"VariantB", nrv.VariantB},
		{"VariantD", nrv.VariantD},
		{"VariantE", nrv.VariantE},
	}
	widths := []int{nrv.Bits8, nrv.Bits16, nrv.Bits32}
	sample := []byte("hello nrv!")

	for _, v := range variants {
		for _, width := range widths {
			t.Run(v.name, func(t *testing.T) {
				stream := encodeLiteralsAndEnd(v.variant, width, sample)
				got, err := nrv.Decode(stream, len(sample), v.variant, width)
				if err != nil {
					t.Fatalf("width %d literals failed: %v", width, err)
				}
				if !bytes.Equal(got, sample) {
					t.Fatalf("width %d got %q, want %q", width, got, sample)
				}

				matchStream, want := encodeLiteralThenMatch(v.variant, width)
				got, err = nrv.Decode(matchStream, len(want), v.variant, width)
				if err != nil {
					t.Fatalf("width %d match failed: %v", width, err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("width %d match got %q, want %q", width, got, want)
				}
			})
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	_, err := nrv.Decode(nil, -1, nrv.VariantB, nrv.Bits8)
	if !errors.Is(err, nrv.ErrFormat) {
		t.Fatalf("expected ErrFormat for negative size, got %v", err)
	}

	_, err = nrv.Decode(make([]byte, 4), 4, nrv.VariantB, 24)
	if !errors.Is(err, nrv.ErrWidth) {
		t.Fatalf("expected ErrWidth, got %v", err)
	}

	_, err = nrv.Decode(nil, 4, nrv.VariantB, nrv.Bits32)
	if !errors.Is(err, nrv.ErrTruncated) {
		t.Fatalf("expected ErrTruncated, got %v", err)
	}

	stream := encodeLiteralsAndEnd(nrv.VariantB, nrv.Bits8, []byte("hi"))
	_, err = nrv.Decode(stream, 10, nrv.VariantB, nrv.Bits8)
	if !errors.Is(err, nrv.ErrFormat) {
		t.Fatalf("expected ErrFormat for size mismatch, got %v", err)
	}

	// Match before any literal tries to read beyond start of output.
	w := newBitWriter(nrv.Bits8)
	w.bit(0)
	writeVarInt(w, 2) // reuseLastDistance = 1, invalid when output is empty
	w.bit(0)
	w.bit(1)
	w.writeEnd(nrv.VariantB)
	_, err = nrv.Decode(w.flush(), 4, nrv.VariantB, nrv.Bits8)
	if !errors.Is(err, nrv.ErrFormat) {
		t.Fatalf("expected ErrFormat for bad distance, got %v", err)
	}
}
