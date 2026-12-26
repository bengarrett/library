package arj

import (
	"bufio"
	"io"
	"math"
)

type bitReader struct {
	r       *bufio.Reader // underlying byte reader
	buf     uint32        // buffered bits, highest bit first
	n       uint          // number of valid bits in buf
	pad     uint          // trailing zero bits appended after EOF or read error
	pastEOF bool          // true once skip consumes into padded bits
}

// newBitReader wraps r in a buffered bit reader, reading the highest bit first.
func newBitReader(r io.Reader) *bitReader {
	return &bitReader{
		r:       bufio.NewReader(r),
		buf:     0,
		n:       0,
		pad:     0,
		pastEOF: false,
	}
}

// fill reads bytes until at least need bits are buffered.
// On read error or EOF it shifts in zero bytes to pad trailing reads.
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

// peek returns the next n bits without advancing the reader.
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

// next returns the n bits and advances the reader.
func (b *bitReader) next(n uint) uint16 {
	v := b.peek(n)
	b.skip(n)
	return v
}
