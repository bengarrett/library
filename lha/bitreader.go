package lha

import (
	"bufio"
	"io"
	"math"
)

// bitReader reads bits from the highest bit first from an underlying stream.
// Once EOF is reached, trailing zero bits are returned so
// table based Huffman lookups can safely peek ahead.
type bitReader struct {
	r       *bufio.Reader // underlying byte stream
	buf     uint32        // buffered bits, highest bit first
	n       uint          // number of valid bits in buf
	pad     uint          // trailing zero bits appended after EOF or read error
	pastEOF bool          // true once skip consumes into padded bits
}

// newBitReader wraps r in a buffered bit reader that reads from the highest bit first.
func newBitReader(r io.Reader) *bitReader {
	return &bitReader{
		r:       bufio.NewReader(r),
		buf:     0,
		n:       0,
		pad:     0,
		pastEOF: false,
	}
}

// fill loads bytes into buf until at least need bits are available.
func (b *bitReader) fill(need uint) {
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

// peek returns the next n bits without advancing the stream.
func (b *bitReader) peek(n uint) uint16 {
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

// skip discards the next n bits from the stream.
func (b *bitReader) skip(n uint) {
	if n == 0 {
		return
	}
	b.fill(n)
	b.n -= n
	if b.n < b.pad {
		b.pastEOF = true
	}
}

// read returns the next n bits and advances the stream.
func (b *bitReader) read(n uint) uint16 {
	v := b.peek(n)
	b.skip(n)
	return v
}
