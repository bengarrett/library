// Package lzh implements bit reading and static Huffman table decoding shared
// by the arj and lha archive packages.
package lzh

import (
	"bufio"
	"io"
	"math"
)

// BitReader reads bits MSB-first from an underlying stream.
// After EOF or a read error it appends zero padding bits so fixed-width
// Huffman peeks remain safe; PastEOF reports whether Skip consumed into that
// padding.
type BitReader struct {
	r       *bufio.Reader // underlying byte stream
	buf     uint32        // buffered bits, highest bit first
	n       uint          // number of valid bits in buf
	pad     uint          // trailing zero bits appended after EOF or read error
	pastEOF bool          // true once Skip consumes into padded bits
}

// NewBitReader wraps r in a buffered MSB-first BitReader.
func NewBitReader(r io.Reader) *BitReader {
	return &BitReader{
		r:       bufio.NewReader(r),
		buf:     0,
		n:       0,
		pad:     0,
		pastEOF: false,
	}
}

// PastEOF reports whether Skip has consumed past the real end of stream.
func (b *BitReader) PastEOF() bool {
	return b.pastEOF
}

// Peek returns the next n bits without advancing the stream.
func (b *BitReader) Peek(n uint) uint16 {
	if n == 0 {
		return 0
	}
	b.fill(n)
	val := (b.buf >> (b.n - n)) & ((1 << n) - 1)
	if val > math.MaxUint16 {
		return 0
	}
	return uint16(val)
}

// Skip discards the next n bits from the stream.
func (b *BitReader) Skip(n uint) {
	if n == 0 {
		return
	}
	b.fill(n)
	b.n -= n
	if b.n < b.pad {
		b.pastEOF = true
	}
}

// Read returns the next n bits and advances the stream.
func (b *BitReader) Read(n uint) uint16 {
	v := b.Peek(n)
	b.Skip(n)
	return v
}

// fill loads bytes into buf until at least need bits are available.
func (b *BitReader) fill(need uint) {
	const byteBits = 8
	for b.n < need {
		by, err := b.r.ReadByte()
		if err != nil {
			b.buf <<= byteBits
			b.n += byteBits
			b.pad += byteBits
			continue
		}
		b.buf = (b.buf << byteBits) | uint32(by)
		b.n += byteBits
	}
}
